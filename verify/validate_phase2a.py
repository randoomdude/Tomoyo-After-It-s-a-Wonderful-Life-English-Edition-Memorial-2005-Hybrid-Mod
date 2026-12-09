"""Independent Phase 2A (CG Gallery) Verification Suite.

Checks:
1. stage\\dat\\mode.cgm (magic, count=98, XOR+LZSS, 0..68 verbatim Steam, 69..97 exact 29 2005 CGs, all 98 exist in g00).
2. stage\\g00\\S_CGM_SAM36..47.g00 (valid G00 type=2 120x180, byte-identical to 2005 sources).
3. stage\\Seen.txt -> SEEN9033 (EOF parse, header/entrypoints/jumps, zero rlBabel, %3 page cycle,
   BG dispatch for pages 0/1/2, slot count $0b[1] for pages 0/1/2 x $06[1501]=0/1,
   unlock/denominator registration for all 98 CGs across all 48 slots,
   and full-screen CG viewer goto_case dispatch for all 48 slots).
"""
from __future__ import annotations

import json
import os
import re
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import paths
import rl_parser
import validate_mod

STEAM_DIR = validate_mod.STEAM_DIR
V2005_DIR = validate_mod.V2005_DIR
STAGE_DIR = validate_mod.STAGE_DIR
RESEARCH_DIR = validate_mod.RESEARCH_DIR


def parse_mode_cgm(path: str) -> List[Tuple[str, int]]:
    with open(path, "rb") as f:
        d = f.read()
    if len(d) < 0x28:
        raise ValueError(f"mode.cgm too small: {len(d)} bytes")
    if d[:16] != b"CGTABLE\x00" + b"\x00" * 8:
        raise ValueError(f"Invalid mode.cgm magic: {d[:16]!r}")
    cnt = struct.unpack_from("<I", d, 0x10)[0]
    if d[0x14:0x20] != b"\x00" * 12:
        raise ValueError(f"Non-zero reserved header bytes 0x14..0x20: {d[0x14:0x20]!r}")
    raw = bytearray(d[0x20:])
    for i in range(len(raw)):
        raw[i] ^= rl_parser.REALLIVE_XOR_KEY[i & 0xFF]
    csize, usize = struct.unpack_from("<II", raw, 0)
    if csize != len(raw):
        raise ValueError(f"mode.cgm comp_size mismatch: header={csize} actual={len(raw)}")
    if usize != cnt * 36:
        raise ValueError(f"mode.cgm uncomp_size mismatch: {usize} != {cnt}*36 ({cnt*36})")
    out = bytearray()
    pos = 8
    while len(out) < usize:
        flags = raw[pos]
        pos += 1
        for bit in range(8):
            if len(out) >= usize:
                break
            if flags & (1 << bit):
                out.append(raw[pos])
                pos += 1
            else:
                w = raw[pos] | (raw[pos + 1] << 8)
                pos += 2
                dist = w >> 4
                count = (w & 0xF) + 2
                for _ in range(count):
                    out.append(out[-dist])
    recs: List[Tuple[str, int]] = []
    for i in range(cnt):
        name_b, flag_idx = struct.unpack_from("<32sI", out, i * 36)
        name = name_b.split(b"\x00", 1)[0].decode("ascii", errors="strict")
        recs.append((name, flag_idx))
    return recs


def trace_seen9033_section(
    instrs: List[rl_parser.Instruction],
    off_to_idx: Dict[int, int],
    start_idx: int,
    env: Dict[Any, int],
    stop_offsets: Set[int],
    max_steps: int = 1000,
) -> Dict[str, Any]:
    """Symbolically execute a straight-line/branching section of SEEN9033 under fixed env."""
    idx = start_idx
    steps = 0
    bg_loaded: List[str] = []
    slot_limit: Optional[int] = None
    gosub_calls: List[Tuple[int, bytes]] = []
    goto_case_hit: Optional[rl_parser.Instruction] = None
    visited: Set[int] = set()

    while 0 <= idx < len(instrs) and steps < max_steps:
        ins = instrs[idx]
        if ins.offset in stop_offsets:
            break
        if idx in visited:
            break
        visited.add(idx)
        steps += 1

        if ins.kind == "assign":
            parsed = validate_mod._parse_assign_simple(ins.raw)
            if parsed is not None:
                lhs, op, rhs = parsed
                if lhs == (0x0B, 1) and op == 0x1E and rhs is not None and rhs[0] == "const":
                    slot_limit = rhs[1]
            idx += 1
            continue

        if ins.kind == "func":
            if (ins.op_type, ins.op_mod, ins.op_code) == (2, 72, 1000):
                m = re.search(rb",(S_CGM_BG\d+)\)$", ins.args_raw)
                if m:
                    bg_loaded.append(m.group(1).decode("ascii"))
            if ins.op_type == 0 and ins.op_mod == 1:
                if ins.op_code == 0:  # goto
                    idx = off_to_idx[ins.jump_targets[0]]
                    continue
                elif ins.op_code in (1, 2):  # goto_if / goto_unless
                    res = validate_mod._eval_simple_cond(ins.args_raw[:-4], env)
                    if res is None:
                        # Stop if unknown condition
                        break
                    take = res if ins.op_code == 1 else (not res)
                    idx = off_to_idx[ins.jump_targets[0]] if take else (idx + 1)
                    continue
                elif ins.op_code == 4:  # goto_case
                    goto_case_hit = ins
                    break
                elif ins.op_code == 16:  # gosub_with
                    gosub_calls.append((ins.jump_targets[0], ins.args_raw))
                    idx += 1
                    continue
                elif ins.op_code in (10, 17):  # ret
                    break
        idx += 1

    return {
        "bg_loaded": bg_loaded,
        "slot_limit": slot_limit,
        "gosub_calls": gosub_calls,
        "goto_case": goto_case_hit,
        "steps": steps,
    }


def parse_goto_case_map(ins: rl_parser.Instruction) -> Dict[Optional[int], int]:
    """Parse goto_case '{ (expr)<u32> ... }' into {case_int_or_None: target_offset}."""
    raw = ins.args_raw
    bpos = raw.find(b"{")
    assert bpos != -1 and raw.endswith(b"}")
    p = bpos + 1
    end = len(raw) - 1
    mapping: Dict[Optional[int], int] = {}
    while p < end:
        assert raw[p] == 0x28  # '('
        close = raw.find(b")", p + 1)
        expr = raw[p + 1 : close]
        tgt = struct.unpack_from("<I", raw, close + 1)[0]
        if expr == b"":
            mapping[None] = tgt
        elif len(expr) == 6 and expr[0] == 0x24 and expr[1] == 0xFF:
            mapping[struct.unpack_from("<i", expr, 2)[0]] = tgt
        else:
            raise ValueError(f"Unexpected goto_case key expr: {expr!r}")
        p = close + 5
    return mapping


def main() -> int:
    rep = validate_mod.Report()

    cg_map_path = os.path.join(RESEARCH_DIR, "cg_gallery_map.json")
    with open(cg_map_path, "r", encoding="utf-8") as f:
        cg_map = json.load(f)

    # 1. Verify stage\dat\mode.cgm
    print("\n=== Phase 2A.1: stage\\dat\\mode.cgm ===")
    steam_cgm_path = str(paths.vanilla_steam_file(Path("dat") / "mode.cgm"))
    stage_cgm_path = os.path.join(STAGE_DIR, "dat", "mode.cgm")
    if not os.path.exists(stage_cgm_path):
        rep.fail(f"Missing {stage_cgm_path}")
        cgm_names: Set[str] = set()
    else:
        try:
            steam_recs = parse_mode_cgm(steam_cgm_path)
            stage_recs = parse_mode_cgm(stage_cgm_path)
            if len(stage_recs) != 98:
                rep.fail(f"stage\\dat\\mode.cgm has {len(stage_recs)} entries (expected 98)")
            else:
                rep.ok("stage\\dat\\mode.cgm parsed cleanly with 98 entries (valid CGTABLE + XOR + LZSS)")

            if stage_recs[:69] != steam_recs:
                rep.fail("stage\\dat\\mode.cgm entries 0..68 do NOT match vanilla Steam verbatim!")
            else:
                rep.ok("stage\\dat\\mode.cgm entries 0..68 match vanilla Steam 100% verbatim")

            expected_append = [(e["name"], e["index"]) for e in cg_map["append_mode_cgm_entries"]]
            if stage_recs[69:] != expected_append:
                rep.fail(f"stage\\dat\\mode.cgm entries 69..97 mismatch! got={stage_recs[69:][:5]} exp={expected_append[:5]}")
            else:
                rep.ok("stage\\dat\\mode.cgm entries 69..97 match all 29 2005 CGs with indices 69..97")

            names = [n.upper() for n, _ in stage_recs]
            idxs = [idx for _, idx in stage_recs]
            if len(set(names)) != len(names) or len(set(idxs)) != len(idxs):
                rep.fail("stage\\dat\\mode.cgm has duplicate CG names or duplicate flag indices!")
            else:
                rep.ok("stage\\dat\\mode.cgm has 98 unique CG names and 98 unique flag indices (0..97)")

            cgm_names = set(names)
            avail_g00 = {
                os.path.splitext(fn)[0].upper()
                for folder in (os.path.join(STEAM_DIR, "g00"), os.path.join(STAGE_DIR, "g00"))
                if os.path.isdir(folder)
                for fn in os.listdir(folder)
            }
            missing_cg_files = sorted(cgm_names - avail_g00)
            if missing_cg_files:
                rep.fail(f"mode.cgm references missing .g00 files: {missing_cg_files}")
            else:
                rep.ok("All 98 CG files listed in stage\\dat\\mode.cgm exist in Steam\\g00 or stage\\g00")
        except Exception as e:
            rep.fail(f"Failed parsing stage\\dat\\mode.cgm: {e}")
            cgm_names = set()

    # 2. Verify stage\g00\S_CGM_SAM36..47.g00
    print("\n=== Phase 2A.2: stage\\g00\\S_CGM_SAM36..47.g00 ===")
    manifest_added: Set[str] = set()
    manifest_path = Path(STEAM_DIR) / "_vanilla_backup" / "manifest.json"
    if manifest_path.is_file():
        try:
            mdata = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
            for rel in mdata.get("added_files", []):
                manifest_added.add(str(rel).replace("/", "\\").lower())
        except Exception:
            pass

    sam_errs = 0
    for grp in cg_map["missing_2005_groups"]:
        src_path = os.path.join(V2005_DIR, "g00", grp["source_sam"])
        dst_path = os.path.join(STAGE_DIR, "g00", grp["target_sam"])
        steam_collision = os.path.join(STEAM_DIR, "g00", grp["target_sam"])
        rel_sam = f"g00\\{grp['target_sam']}".lower()
        if os.path.exists(steam_collision) and rel_sam not in manifest_added:
            rep.fail(f"{grp['target_sam']} collides with existing vanilla Steam\\g00 file!")
            sam_errs += 1
        if not os.path.exists(dst_path):
            rep.fail(f"Missing staged thumbnail {dst_path}")
            sam_errs += 1
            continue
        with open(src_path, "rb") as f:
            sb = f.read()
        with open(dst_path, "rb") as f:
            db = f.read()
        if sb != db:
            rep.fail(f"{grp['target_sam']} is not byte-identical to 2005 {grp['source_sam']}!")
            sam_errs += 1
        gtype = db[0]
        w, h = struct.unpack_from("<HH", db, 1)
        if gtype != 2 or w != 120 or h != 180:
            rep.fail(f"{grp['target_sam']} unexpected G00 header: type={gtype} {w}x{h}")
            sam_errs += 1
    if sam_errs == 0:
        rep.ok("All 12 thumbnails S_CGM_SAM36..47.g00 staged (type=2, 120x180, byte-identical to 2005 sources, zero collisions)")

    # 3. Verify SEEN9033 in stage\Seen.txt
    print("\n=== Phase 2A.3: SEEN9033 Gallery Script Verification ===")
    stage_seen_path = os.path.join(STAGE_DIR, "Seen.txt")
    steam_seen_path = str(paths.vanilla_steam_file("Seen.txt"))
    with open(stage_seen_path, "rb") as f:
        st_data = f.read()
    with open(steam_seen_path, "rb") as f:
        sm_data = f.read()
    st_idx = rl_parser.read_seen_index(stage_seen_path)
    sm_idx = rl_parser.read_seen_index(steam_seen_path)

    off, length = st_idx[9033]
    hdr, bc = rl_parser.parse_seen_blob(st_data[off : off + length], strict_lzss_eof=False)
    instrs = rl_parser.parse_bytecode(bc)
    off_to_idx = {ins.offset: i for i, ins in enumerate(instrs)}
    valid_offs = set(off_to_idx.keys()) | {len(bc)}

    if instrs[-1].end_offset != len(bc):
        rep.fail(f"SEEN9033: parse stopped before EOF ({instrs[-1].end_offset:#x} != {len(bc):#x})")
    else:
        rep.ok(f"SEEN9033: parsed {len(instrs)} instructions to exact EOF ({len(bc):#x} bytes)")

    # Header / entrypoints / kidoku / jumps / rlBabel
    hdr_errs = []
    if hdr.int_2c not in valid_offs:
        hdr_errs.append(f"int_2c={hdr.int_2c:#x} invalid")
    if hdr.int_30 not in valid_offs:
        hdr_errs.append(f"int_30={hdr.int_30:#x} invalid")
    for ins in instrs:
        if ins.kind == "entry":
            ep_idx = hdr.kidoku_table[ins.value] - 1000000
            if hdr.entrypoints[ep_idx] != ins.offset:
                hdr_errs.append(f"entrypoint[{ep_idx}]={hdr.entrypoints[ep_idx]:#x} != '!' @{ins.offset:#x}")
    bad_jumps = [(ins.offset, t) for ins in instrs for t in ins.jump_targets if t not in valid_offs]
    dll_calls = [ins for ins in instrs if ins.kind == "func" and ins.op_type == 2 and ins.op_mod == 1]

    if hdr_errs:
        rep.fail(f"SEEN9033 header errors: {hdr_errs}")
    else:
        rep.ok(f"SEEN9033: header & entrypoints valid (ep[0]={hdr.entrypoints[0]:#x}, ep[1]={hdr.entrypoints[1]:#x})")
    if bad_jumps:
        rep.fail(f"SEEN9033 has {len(bad_jumps)} bad jump targets: {bad_jumps[:5]}")
    else:
        rep.ok(f"SEEN9033: all {sum(len(ins.jump_targets) for ins in instrs)} jump/call/case targets valid")
    if dll_calls:
        rep.fail(f"SEEN9033 has {len(dll_calls)} DLL calls!")
    else:
        rep.ok("SEEN9033: ZERO DLL / rlBabel calls")

    # Check page cycle ($06[1013] = ($06[1013] + 1) % 3)
    page_cycle_pat3 = b"$\x06[$\xff\xf5\x03\x00\x00]\\\x1e($\x06[$\xff\xf5\x03\x00\x00]\\\x00$\xff\x01\x00\x00\x00)\\\x04$\xff\x03\x00\x00\x00"
    page_cycle_pat2 = b"$\x06[$\xff\xf5\x03\x00\x00]\\\x1e($\x06[$\xff\xf5\x03\x00\x00]\\\x00$\xff\x01\x00\x00\x00)\\\x04$\xff\x02\x00\x00\x00"
    if page_cycle_pat3 in bc and page_cycle_pat2 not in bc:
        rep.ok("SEEN9033: page cycle updated cleanly to ($06[1013] + 1) % 3")
    else:
        rep.fail(f"SEEN9033: page cycle check failed (has_%3={page_cycle_pat3 in bc}, has_%2={page_cycle_pat2 in bc})")

    # Locate BG dispatch (right after objFree(242, 0) #(2,62,10) before S_CGM_BG00)
    bg_obj_free_idx = next(
        i for i, ins in enumerate(instrs)
        if ins.kind == "func"
        and (ins.op_type, ins.op_mod, ins.op_code) == (2, 62, 10)
        and ins.args_raw == b"($\xff\xf2\x00\x00\x00$\xff\x00\x00\x00\x00)"
        and any(b"S_CGM_BG" in instrs[j].raw for j in range(i + 1, min(len(instrs), i + 25)))
    )
    bg_idx = bg_obj_free_idx + 1

    # Locate the remaining page==0 dispatch blocks (slot-limit, unlock/count table, viewer)
    page_cmp0_idxs = [
        i for i, ins in enumerate(instrs)
        if ins.kind == "func"
        and (ins.op_type, ins.op_mod, ins.op_code) == (0, 1, 2)
        and ins.args_raw[:-4] == b"($\x06[$\xff\xf5\x03\x00\x00]\\($\xff\x00\x00\x00\x00)"
        and i > bg_obj_free_idx + 15
    ]
    print(f"  BG section starts @{instrs[bg_idx].offset:#x}; page==0 dispatch blocks at {[hex(instrs[i].offset) for i in page_cmp0_idxs]}")
    if len(page_cmp0_idxs) != 3:
        rep.fail(f"SEEN9033: expected 3 post-BG page==0 dispatch blocks (limit, unlock, viewer), found {len(page_cmp0_idxs)}")
        return 1

    lim_idx, unlock_idx, view_idx = page_cmp0_idxs

    # Find stop offset for BG dispatch (objPos (2, 82, 1000) right after BG loads)
    bg_stop = next(
        ins.offset for ins in instrs[bg_idx:]
        if ins.kind == "func" and (ins.op_type, ins.op_mod, ins.op_code) == (2, 82, 1000)
    )
    # Find stop offset for slot-limit dispatch ($0b[0] = 0 loop init)
    lim_stop = next(
        ins.offset for ins in instrs[lim_idx:]
        if ins.kind == "assign" and ins.raw == b"$\x0b[$\xff\x00\x00\x00\x00]\\\x1e$\xff\x00\x00\x00\x00"
    )

    # A) Verify BG dispatch for all 3 pages x $06[1501] in {0, 1}
    bg_errs = 0
    for pg in (0, 1, 2):
        for f1501 in (0, 1):
            env = {(0x06, 1013): pg, (0x06, 1501): f1501}
            res = trace_seen9033_section(instrs, off_to_idx, bg_idx, env, {bg_stop})
            if len(res["bg_loaded"]) != 1:
                rep.fail(f"SEEN9033 BG dispatch failed for page={pg}, $06[1501]={f1501}: loaded={res['bg_loaded']}")
                bg_errs += 1
            else:
                bg_name = res["bg_loaded"][0]
                if not paths.vanilla_steam_file(Path("g00") / f"{bg_name}.g00").exists():
                    rep.fail(f"SEEN9033 BG {bg_name}.g00 does not exist in Steam\\g00!")
                    bg_errs += 1
    if bg_errs == 0:
        rep.ok("SEEN9033: BG dispatch loads valid S_CGM_BGxx.g00 for all 3 pages (0, 1, 2) x $06[1501]={0,1}")

    # B) Verify slot count $0b[1] for all 3 pages x $06[1501] in {0, 1}
    slot_limits: Dict[Tuple[int, int], Optional[int]] = {}
    for pg in (0, 1, 2):
        for f1501 in (0, 1):
            env = {(0x06, 1013): pg, (0x06, 1501): f1501}
            res = trace_seen9033_section(instrs, off_to_idx, lim_idx, env, {lim_stop})
            slot_limits[(pg, f1501)] = res["slot_limit"]
    print(f"  Slot limits $0b[1] by (page, $06[1501]): {slot_limits}")
    if (
        slot_limits[(0, 0)] == 20
        and slot_limits[(0, 1)] == 20
        and slot_limits[(1, 0)] == 20
        and slot_limits[(1, 1)] == 20
        and slot_limits[(2, 0)] == 8
        and slot_limits[(2, 1)] == 8
    ):
        rep.ok("SEEN9033: slot limits exact for Option A (Page 0=20, Page 1=20, Page 2=8 for both $06[1501]=0 and 1)")
    else:
        rep.fail(f"SEEN9033: unexpected slot limits for Option A: {slot_limits} (expected P0=20, P1=20, P2=8)")

    # C) Verify unlock/denominator table for all 3 pages
    # Parse gosub_with args: (a\x00$\xff<u32 slot>a\x01<CG_NAME>)
    def parse_unlock_calls(calls: List[Tuple[int, bytes]]) -> Dict[int, List[str]]:
        out: Dict[int, List[str]] = {}
        for _, araw in calls:
            m = re.match(rb"^\(a\x00\$\xff(....)a\x01([A-Za-z0-9_]+)\)$", araw[:-4], re.DOTALL)
            if m:
                sl = struct.unpack("<I", m.group(1))[0]
                cg = m.group(2).decode("ascii").upper()
                out.setdefault(sl, []).append(cg)
        return out

    unlock_by_page_f1: Dict[int, Dict[int, List[str]]] = {}
    unlock_by_page_f0: Dict[int, Dict[int, List[str]]] = {}
    for pg in (0, 1, 2):
        r1 = trace_seen9033_section(instrs, off_to_idx, unlock_idx, {(0x06, 1013): pg, (0x06, 1501): 1}, set(), max_steps=2000)
        r0 = trace_seen9033_section(instrs, off_to_idx, unlock_idx, {(0x06, 1013): pg, (0x06, 1501): 0}, set(), max_steps=2000)
        unlock_by_page_f1[pg] = parse_unlock_calls(r1["gosub_calls"])
        unlock_by_page_f0[pg] = parse_unlock_calls(r0["gosub_calls"])

    all_unlock_cgs = [cg for pg_d in unlock_by_page_f1.values() for cgs in pg_d.values() for cg in cgs]
    print(
        f"  Unlock table counts ($06[1501]=1): P0={len(unlock_by_page_f1[0])} slots, "
        f"P1={len(unlock_by_page_f1[1])} slots, P2={len(unlock_by_page_f1[2])} slots, total CGs={len(all_unlock_cgs)}"
    )
    # Note: In vanilla Steam SEEN9033, CG64B/C/E/F are animated sub-frames shown via CG64A/CG64D (2-arg gosub_with)
    # so vanilla Steam unlock table registers 65 CGs (69 minus CG64B/C/E/F) + 29 new 2005 CGs = 94 CGs across 48 slots.
    vanilla_non_gallery_subframes = {"CG64B", "CG64C", "CG64E", "CG64F"}
    expected_unlock_cgs = cgm_names - vanilla_non_gallery_subframes
    if set(all_unlock_cgs) != expected_unlock_cgs or len(all_unlock_cgs) != len(expected_unlock_cgs):
        rep.fail(
            f"SEEN9033 unlock table CG mismatch! total={len(all_unlock_cgs)} "
            f"missing={sorted(expected_unlock_cgs - set(all_unlock_cgs))} extra={sorted(set(all_unlock_cgs) - expected_unlock_cgs)}"
        )
    else:
        rep.ok(
            f"SEEN9033: unlock/denominator table registers all {len(all_unlock_cgs)} gallery CGs "
            f"(65 vanilla Steam + 29 new 2005) across 48 slots"
        )

    # Verify Option A placement of all 12 new groups in BOTH $06[1501]=0 and $06[1501]=1!
    slot_errs = 0
    for grp in cg_map["missing_2005_groups"]:
        gslot = grp["target_slot_index"]  # 36..47
        pg = gslot // 20  # 1 for 36..39, 2 for 40..47
        lslot = gslot % 20  # 16..19 for P1, 0..7 for P2
        exp_cgs = [c["name"].upper() for c in grp["cgs"]]
        got_f1 = unlock_by_page_f1[pg].get(lslot, [])
        got_f0 = unlock_by_page_f0[pg].get(lslot, [])
        if got_f1 != exp_cgs or got_f0 != exp_cgs:
            rep.fail(f"SEEN9033 unlock slot {gslot} (P{pg}[{lslot}]): exp={exp_cgs}, got(f1501=1)={got_f1}, got(f1501=0)={got_f0}")
            slot_errs += 1
    if slot_errs == 0:
        rep.ok("SEEN9033: all 12 new 2005 groups registered cleanly in Page 1[16..19] & Page 2[0..7] regardless of $06[1501]")

    # D) Verify full-screen CG viewer (goto_case) for all 3 pages and all 48 slots!
    viewer_by_page: Dict[int, Dict[int, List[str]]] = {}
    for pg in (0, 1, 2):
        r = trace_seen9033_section(instrs, off_to_idx, view_idx, {(0x06, 1013): pg, (0x06, 1501): 1}, set(), max_steps=500)
        gc_ins = r["goto_case"]
        if gc_ins is None:
            rep.fail(f"SEEN9033 viewer: no goto_case reached for page={pg}!")
            continue
        case_map = parse_goto_case_map(gc_ins)
        pg_viewer: Dict[int, List[str]] = {}
        for case_k, tgt_off in case_map.items():
            if case_k is None:
                continue
            # Scan case body until unconditional goto or ret (0,1,0) / (0,1,10)
            c_idx = off_to_idx[tgt_off]
            cgs_shown: List[str] = []
            for j in range(c_idx, min(len(instrs), c_idx + 120)):
                ci = instrs[j]
                if ci.kind == "func" and ci.op_type == 0 and ci.op_mod == 1:
                    if ci.op_code == 16:  # gosub_with(a\x01<CG_NAME>) or 2-arg (a\x01<CG_NAME>a\x01<BASE>)
                        m = re.match(rb"^\(a\x01([A-Za-z0-9_]+)(?:a\x01[A-Za-z0-9_]+)?\)$", ci.args_raw[:-4])
                        if m:
                            cgs_shown.append(m.group(1).decode("ascii").upper())
                    elif ci.op_code in (0, 10):  # break/goto end of switch or ret
                        break
            pg_viewer[case_k] = cgs_shown
        viewer_by_page[pg] = pg_viewer

    view_errs = 0
    for pg in (0, 1, 2):
        if viewer_by_page.get(pg) != unlock_by_page_f1.get(pg):
            # Diff slots
            all_k = sorted(set(viewer_by_page.get(pg, {}).keys()) | set(unlock_by_page_f1.get(pg, {}).keys()))
            for k in all_k:
                v_cgs = viewer_by_page.get(pg, {}).get(k)
                u_cgs = unlock_by_page_f1.get(pg, {}).get(k)
                if v_cgs != u_cgs:
                    rep.fail(f"SEEN9033 P{pg}[{k}] viewer vs unlock mismatch: viewer={v_cgs} unlock={u_cgs}")
                    view_errs += 1
    if view_errs == 0:
        rep.ok("SEEN9033: full-screen CG viewer matches unlock table 100% across all 3 pages / 48 slots / 98 CGs")

    # E) Also check vanilla Steam SEEN9033 slots (0..35) are 100% intact
    so, sl = sm_idx[9033]
    _, sbc = rl_parser.parse_seen_blob(sm_data[so : so + sl])
    sinstrs = rl_parser.parse_bytecode(sbc)
    s_off_to_idx = {ins.offset: i for i, ins in enumerate(sinstrs)}
    s_p0 = [
        i for i, ins in enumerate(sinstrs)
        if ins.kind == "func"
        and (ins.op_type, ins.op_mod, ins.op_code) == (0, 1, 2)
        and ins.args_raw[:-4] == b"($\x06[$\xff\xf5\x03\x00\x00]\\($\xff\x00\x00\x00\x00)"
    ]
    s_unlock_p0 = parse_unlock_calls(
        trace_seen9033_section(sinstrs, s_off_to_idx, s_p0[2], {(0x06, 1013): 0, (0x06, 1501): 1}, set(), max_steps=2000)["gosub_calls"]
    )
    s_unlock_p1 = parse_unlock_calls(
        trace_seen9033_section(sinstrs, s_off_to_idx, s_p0[2], {(0x06, 1013): 1, (0x06, 1501): 1}, set(), max_steps=2000)["gosub_calls"]
    )
    van_errs = 0
    if unlock_by_page_f1[0] != s_unlock_p0:
        rep.fail("SEEN9033: vanilla Page 0 slots (0..19) altered!")
        van_errs += 1
    for sl_i, exp_cgs in s_unlock_p1.items():
        if unlock_by_page_f1[1].get(sl_i) != exp_cgs:
            rep.fail(f"SEEN9033: vanilla Page 1 slot {sl_i} altered: got={unlock_by_page_f1[1].get(sl_i)} exp={exp_cgs}")
            van_errs += 1
    if van_errs == 0:
        rep.ok("SEEN9033: all 36 vanilla Steam gallery slots (0..35, 69 CGs) preserved 100% intact")

    print("\n" + "=" * 60)
    print(f"PHASE 2A VERIFICATION SUMMARY: {len(rep.passes)} passed, {len(rep.warnings)} warnings, {len(rep.failures)} failures")
    print("=" * 60)
    if rep.failures:
        print("FAILURES:")
        for f in rep.failures:
            print(f"  - {f}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
