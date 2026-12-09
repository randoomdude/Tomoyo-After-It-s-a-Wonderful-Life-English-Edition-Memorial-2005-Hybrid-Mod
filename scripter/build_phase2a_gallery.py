#!/usr/bin/env python3
"""
Phase 2A CG Gallery Builder:
1. Builds stage\dat\mode.cgm (98 entries: 0..68 vanilla Steam verbatim + 69..97 the 29 2005 CGs).
2. Patches SEEN9033 inside stage\Seen.txt using Option A:
   - Page cycle: ($06[1013] + 1) % 3  (Pages 0, 1, 2 -> S_CGM_BG00, BG01, BG02)
   - Page 0: slots 0..19  (S_CGM_SAM00..19, 20 slots, vanilla)
   - Page 1: slots 0..19  (S_CGM_SAM20..35 vanilla + S_CGM_SAM36..39 on slots 16..19)
   - Page 2: slots 0..7   (S_CGM_SAM40..47 on slots 0..7)
"""

from __future__ import annotations

import json
import struct
import sys
from pathlib import Path
from typing import Dict, List, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from rl_tool import (
    Instruction,
    Scenario,
    SeenArchive,
    assemble_scenario,
    lzss_compress,
    lzss_decompress,
    make_assign_const,
    make_goto,
    make_int_lit,
    make_var_ref,
    parse_bytecode,
    validate_instructions,
)

sys.path.insert(0, str(SCRIPT_DIR.parent))
import paths

STEAM_ROOT = paths.STEAM_DIR
STEAM_MODE_CGM = paths.vanilla_steam_file(Path("dat") / "mode.cgm")
HYBRID_ROOT = paths.REPO_ROOT
GALLERY_MAP_PATH = paths.RESEARCH_DIR / "cg_gallery_map.json"
STAGE_MODE_CGM = paths.STAGE_DIR / "dat" / "mode.cgm"
STAGE_SEEN = paths.STAGE_DIR / "Seen.txt"

# Option A slot groups
PAGE1_NEW_SLOTS: List[Tuple[int, List[str]]] = [
    (16, ["CG17A", "CG17B"]),
    (17, ["CG18"]),
    (18, ["HCG01", "HCG01Y"]),
    (19, ["HCG03A", "HCG03B"]),
]

PAGE2_SLOTS: List[Tuple[int, List[str]]] = [
    (0, ["HCG04A", "HCG04B", "HCG04C", "HCG04D", "HCG04E"]),
    (1, ["HCG05A", "HCG05B", "HCG05C"]),
    (2, ["HCG06A", "HCG06B"]),
    (3, ["HCG07"]),
    (4, ["HCG08A", "HCG08B"]),
    (5, ["HCG09A", "HCG09B", "HCG09C"]),
    (6, ["HCG10A", "HCG10B"]),
    (7, ["HCG11A", "HCG11B", "HCG11C", "HCG11D"]),
]


# ---------------------------------------------------------------------------
# 1. Build stage\dat\mode.cgm
# ---------------------------------------------------------------------------

def build_mode_cgm(gallery_map: dict) -> None:
    raw = STEAM_MODE_CGM.read_bytes()
    assert raw[:8] == b"CGTABLE\x00", f"Unexpected mode.cgm magic: {raw[:8]!r}"
    steam_cnt = struct.unpack_from("<I", raw, 0x10)[0]
    assert steam_cnt == 69, f"Expected 69 Steam mode.cgm entries, got {steam_cnt}"
    steam_recs = lzss_decompress(raw[0x20:], expected_uncomp=steam_cnt * 36)
    assert len(steam_recs) == 69 * 36

    append_entries = gallery_map["append_mode_cgm_entries"]
    assert len(append_entries) == 29

    buf = bytearray(steam_recs)
    for entry in append_entries:
        idx = int(entry["index"])
        name = str(entry["name"]).encode("ascii")
        assert len(name) < 32
        buf.extend(name.ljust(32, b"\x00"))
        buf.extend(struct.pack("<I", idx))

    total_cnt = steam_cnt + len(append_entries)
    assert total_cnt == 98 and len(buf) == 98 * 36

    hdr = bytearray(32)
    hdr[:8] = b"CGTABLE\x00"
    struct.pack_into("<I", hdr, 0x10, total_cnt)
    comp = lzss_compress(bytes(buf))
    out_bytes = bytes(hdr) + comp

    STAGE_MODE_CGM.parent.mkdir(parents=True, exist_ok=True)
    STAGE_MODE_CGM.write_bytes(out_bytes)

    # Round-trip verify
    rt = STAGE_MODE_CGM.read_bytes()
    rt_cnt = struct.unpack_from("<I", rt, 0x10)[0]
    rt_recs = lzss_decompress(rt[0x20:], expected_uncomp=rt_cnt * 36)
    assert rt_cnt == 98 and rt_recs == bytes(buf), "mode.cgm round-trip mismatch!"
    assert rt_recs[: 69 * 36] == steam_recs, "Vanilla 0..68 mode.cgm records altered!"
    print(f"mode.cgm OK: {len(raw)}B (69 entries) -> {len(out_bytes)}B (98 entries), round-trip verified.")


# ---------------------------------------------------------------------------
# 2. Patch SEEN9033 in stage\Seen.txt
# ---------------------------------------------------------------------------

def make_goto_unless_var_eq(bank: int, idx: int, val: int, label: str) -> Instruction:
    cond = b"\x28" + make_var_ref(bank, idx) + b"\x5C\x28" + make_int_lit(val) + b"\x29"
    hdr = b"#\x00\x01\x02\x00\x00\x00\x00"
    raw = hdr + cond + b"\x00\x00\x00\x00"
    return Instruction(
        offset=-1,
        kind="FUNC",
        raw=raw,
        op_type=0,
        op_module=1,
        op_code=2,
        argc=0,
        overload=0,
        jump_rel_offsets=[len(hdr) + len(cond)],
        jump_labels=[label],
    )


def make_gosub_with_count(slot: int, cg_name: str, helper_label: str) -> Instruction:
    # #\x00\x01\x10\x00\x02\x00\x00(a\x00$\xff<slot>a\x01<CG_NAME>)<u32 helper>
    hdr = struct.pack("<BBBHHB", 0x23, 0, 1, 16, 2, 0)
    args = b"(a\x00" + make_int_lit(slot) + b"a\x01" + cg_name.encode("ascii") + b")"
    raw = hdr + args + b"\x00\x00\x00\x00"
    return Instruction(
        offset=-1,
        kind="FUNC",
        raw=raw,
        op_type=0,
        op_module=1,
        op_code=16,
        argc=2,
        overload=0,
        jump_rel_offsets=[len(hdr) + len(args)],
        jump_labels=[helper_label],
    )


def make_gosub_with_view(cg_name: str, helper_label: str) -> Instruction:
    # #\x00\x01\x10\x00\x01\x00\x00(a\x01<CG_NAME>)<u32 helper>
    hdr = struct.pack("<BBBHHB", 0x23, 0, 1, 16, 1, 0)
    args = b"(a\x01" + cg_name.encode("ascii") + b")"
    raw = hdr + args + b"\x00\x00\x00\x00"
    return Instruction(
        offset=-1,
        kind="FUNC",
        raw=raw,
        op_type=0,
        op_module=1,
        op_code=16,
        argc=1,
        overload=0,
        jump_rel_offsets=[len(hdr) + len(args)],
        jump_labels=[helper_label],
    )


def make_ret_with_void() -> Instruction:
    return Instruction(-1, "FUNC", b"#\x00\x01\x11\x00\x00\x00\x01", 0, 1, 17, 0, 1)


def make_slot_view_case(case_label: str, cgs: List[str], view_helper_label: str, end_label: str) -> List[Instruction]:
    """Emit viewer case body matching Steam SEEN9033 exactly."""
    out: List[Instruction] = []
    for i, cg in enumerate(cgs):
        next_lbl = f"{case_label}_v{i + 1}"
        call = make_gosub_with_view(cg, view_helper_label)
        if i == 0:
            call.label = case_label
        out.append(call)
        # $0b[0] = $store
        out.append(Instruction(-1, "EXPR", make_var_ref(0x0B, 0) + b"\x5C\x1E\x24\xC8"))
        # goto_unless($0b[0] == 1) -> next_lbl
        out.append(make_goto_unless_var_eq(0x0B, 0, 1, next_lbl))
        # ret_with()
        out.append(make_ret_with_void())
        # label next_lbl
        out.append(Instruction(-1, "LINE", b"\n\x00\x00", label=next_lbl))
    out.append(make_goto(end_label))
    return out


def make_goto_case_b10(cases: List[Tuple[int | None, str]]) -> Instruction:
    """Emit goto_case($0b[10]) { (val)<u32> ... ()<u32> }."""
    argc = len(cases)
    hdr = struct.pack("<BBBHHB", 0x23, 0, 1, 4, argc, 0)
    cond = b"(" + make_var_ref(0x0B, 10) + b"){"
    buf = bytearray(hdr + cond)
    rels: List[int] = []
    labels: List[str] = []
    for val, lbl in cases:
        if val is None:
            buf.extend(b"()")
        else:
            buf.extend(b"(" + make_int_lit(val) + b")")
        rels.append(len(buf))
        buf.extend(b"\x00\x00\x00\x00")
        labels.append(lbl)
    buf.extend(b"}")
    return Instruction(
        offset=-1,
        kind="FUNC",
        raw=bytes(buf),
        op_type=0,
        op_module=1,
        op_code=4,
        argc=argc,
        overload=0,
        jump_rel_offsets=rels,
        jump_labels=labels,
    )


def patch_seen9033(raw_9033: bytes) -> bytes:
    sc = Scenario.parse_raw(raw_9033)
    insns = parse_bytecode(sc.bytecode)

    # Sanity-check exact vanilla anchors before patching
    by_off = {ins.offset: ins for ins in insns}
    assert 0x0F7F in by_off and b"\\\x04$\xff\x02\x00\x00\x00" in by_off[0x0F7F].raw
    assert 0x1E52 in by_off and 0x1F12 in by_off
    assert 0x251D in by_off  # count helper
    assert 0x2B44 in by_off and 0x2F22 in by_off and 0x2FBA in by_off
    assert 0x3CF6 in by_off and 0x3D19 in by_off and 0x48A5 in by_off and 0x48B1 in by_off and 0x48C8 in by_off

    # Extract existing Page 1 goto_case targets (cases 0..15 + default)
    p1_gc_ins = by_off[0x3D19]
    p1_old_targets = p1_gc_ins.get_jump_targets()
    assert len(p1_old_targets) == 17, f"Expected 17 targets in Page 1 goto_case, got {len(p1_old_targets)}"

    # Map original offsets we need symbolic labels for
    orig_label_targets: Dict[int, str] = {
        0x1F12: "L_VIS_LOOP",
        0x251D: "L_COUNT_HELPER",
        0x2FBA: "L_COUNT_RET",
        0x48A5: "L_VIEW_P1_END",
        0x48B1: "L_VIEW_RET",
        0x48C8: "L_VIEW_HELPER",
    }
    for ci, tgt in enumerate(p1_old_targets[:-1]):
        orig_label_targets[tgt] = f"L_VIEW_P1_C{ci}"

    new_insns: List[Instruction] = []
    steam_orig_to_new_idx: Dict[int, int] = {}

    i = 0
    while i < len(insns):
        ins = insns[i]
        off = ins.offset

        # A. Page cycle @ 0x0f7f: % 2 -> % 3
        if off == 0x0F7F:
            patched_raw = ins.raw.replace(b"\\\x04$\xff\x02\x00\x00\x00", b"\\\x04$\xff\x03\x00\x00\x00", 1)
            assert patched_raw != ins.raw
            steam_orig_to_new_idx[off] = len(new_insns)
            new_insns.append(Instruction(off, ins.kind, patched_raw))
            i += 1
            continue

        # A2. BG dispatch @ 0x1497..0x15b3:
        #     Vanilla only loaded S_CGM_BG00 (20-slot grid) for Page 0 and S_CGM_BG01/02 (15/16-slot)
        #     for Page 1, leaving Page 2 blank after objFree(242, 0).
        #     Load S_CGM_BG00 cleanly for all 3 pages (0, 1, 2) so Page 1 (20 slots) & Page 2 (8 slots)
        #     always have a valid background grid!
        if off == 0x1497:
            steam_orig_to_new_idx[off] = len(new_insns)
            bg00_ins = by_off[0x14BA]
            new_insns.append(
                Instruction(
                    -1,
                    bg00_ins.kind,
                    bg00_ins.raw,
                    bg00_ins.op_type,
                    bg00_ins.op_module,
                    bg00_ins.op_code,
                    bg00_ins.argc,
                    bg00_ins.overload,
                )
            )
            while i < len(insns) and insns[i].offset < 0x15B3:
                i += 1
            continue

        # B. Visible slot count @ 0x1e52..0x1f12:
        #    Replace Page 1's 15/16-slot logic with:
        #      if $06[1013] == 1: $0b[1] = 20; goto L_VIS_LOOP
        #      if $06[1013] == 2: $0b[1] = 8
        #    (preserve orig_offset_map for 0x1e52 -> start of this block)
        if off == 0x1E52:
            steam_orig_to_new_idx[off] = len(new_insns)
            new_insns.append(make_goto_unless_var_eq(0x06, 1013, 1, "L_VIS_P2"))
            new_insns.append(make_assign_const(0x0B, 1, 20))
            new_insns.append(make_goto("L_VIS_LOOP"))
            p2_vis = make_goto_unless_var_eq(0x06, 1013, 2, "L_VIS_LOOP")
            p2_vis.label = "L_VIS_P2"
            new_insns.append(p2_vis)
            new_insns.append(make_assign_const(0x0B, 1, 8))
            # Skip original instructions up to (but not including) 0x1f12
            while i < len(insns) and insns[i].offset < 0x1F12:
                i += 1
            continue

        # C. Page 1 count calc header @ 0x2b44:
        #    Change goto_unless($06[1013] == 1) -> 0x2fba  to  -> L_COUNT_P2
        if off == 0x2B44:
            steam_orig_to_new_idx[off] = len(new_insns)
            new_insns.append(make_goto_unless_var_eq(0x06, 1013, 1, "L_COUNT_P2"))
            i += 1
            continue

        # D. Page 1 slot 15 gate @ 0x2f22:
        #    Change goto_unless($06[1501] == 1) -> 0x2fba  to  -> L_COUNT_P1_NEW
        if off == 0x2F22:
            steam_orig_to_new_idx[off] = len(new_insns)
            new_insns.append(make_goto_unless_var_eq(0x06, 1501, 1, "L_COUNT_P1_NEW"))
            i += 1
            continue

        # E. Insert Page 1 new slots (16..19) + Page 2 slots (0..7) right before L_COUNT_RET @ 0x2fba
        if off == 0x2FBA:
            # Page 1 slots 16..19
            p1_marker = Instruction(-1, "LINE", b"\n\x00\x00", label="L_COUNT_P1_NEW")
            new_insns.append(p1_marker)
            for slot, cgs in PAGE1_NEW_SLOTS:
                for cg in cgs:
                    new_insns.append(make_gosub_with_count(slot, cg, "L_COUNT_HELPER"))
            new_insns.append(make_goto("L_COUNT_RET"))

            # Page 2 slots 0..7
            p2_hdr = make_goto_unless_var_eq(0x06, 1013, 2, "L_COUNT_RET")
            p2_hdr.label = "L_COUNT_P2"
            new_insns.append(p2_hdr)
            for slot, cgs in PAGE2_SLOTS:
                for cg in cgs:
                    new_insns.append(make_gosub_with_count(slot, cg, "L_COUNT_HELPER"))

            # Now emit original 0x2fba (ret) with label L_COUNT_RET
            steam_orig_to_new_idx[off] = len(new_insns)
            copied = Instruction(
                off, ins.kind, ins.raw, ins.op_type, ins.op_module, ins.op_code, ins.argc, ins.overload,
                label="L_COUNT_RET",
            )
            new_insns.append(copied)
            i += 1
            continue

        # F. Page 1 viewer header @ 0x3cf6:
        #    Change goto_unless($06[1013] == 1) -> 0x48b1  to  -> L_VIEW_P2
        if off == 0x3CF6:
            steam_orig_to_new_idx[off] = len(new_insns)
            new_insns.append(make_goto_unless_var_eq(0x06, 1013, 1, "L_VIEW_P2"))
            i += 1
            continue

        # G. Page 1 viewer goto_case @ 0x3d19:
        #    Expand from 16 cases (0..15) + default to 20 cases (0..19) + default
        if off == 0x3D19:
            steam_orig_to_new_idx[off] = len(new_insns)
            cases: List[Tuple[int | None, str]] = [(ci, f"L_VIEW_P1_C{ci}") for ci in range(16)]
            for slot, _ in PAGE1_NEW_SLOTS:
                cases.append((slot, f"L_VIEW_P1_C{slot}"))
            cases.append((None, "L_VIEW_P1_END"))
            new_insns.append(make_goto_case_b10(cases))
            i += 1
            continue

        # H. Right before 0x48a5 (end of Page 1 goto_case): emit new Page 1 cases 16..19
        if off == 0x48A5:
            for slot, cgs in PAGE1_NEW_SLOTS:
                new_insns.extend(make_slot_view_case(f"L_VIEW_P1_C{slot}", cgs, "L_VIEW_HELPER", "L_VIEW_P1_END"))
            # Emit original 0x48a5 (labeled L_VIEW_P1_END)
            steam_orig_to_new_idx[off] = len(new_insns)
            copied = Instruction(
                off, ins.kind, ins.raw, ins.op_type, ins.op_module, ins.op_code, ins.argc, ins.overload,
                jump_rel_offsets=list(ins.jump_rel_offsets),
                label="L_VIEW_P1_END",
            )
            new_insns.append(copied)
            i += 1
            continue

        # I. Right before 0x48b1 (L_VIEW_RET): emit Page 2 viewer block!
        if off == 0x48B1:
            # Make sure Page 1 jumps over Page 2 to L_VIEW_RET
            new_insns.append(make_goto("L_VIEW_RET"))

            p2_view_hdr = make_goto_unless_var_eq(0x06, 1013, 2, "L_VIEW_RET")
            p2_view_hdr.label = "L_VIEW_P2"
            new_insns.append(p2_view_hdr)

            p2_cases: List[Tuple[int | None, str]] = [(slot, f"L_VIEW_P2_C{slot}") for slot, _ in PAGE2_SLOTS]
            p2_cases.append((None, "L_VIEW_RET"))
            new_insns.append(make_goto_case_b10(p2_cases))

            for slot, cgs in PAGE2_SLOTS:
                new_insns.extend(make_slot_view_case(f"L_VIEW_P2_C{slot}", cgs, "L_VIEW_HELPER", "L_VIEW_RET"))

            # Emit original 0x48b1 (ret_with) labeled L_VIEW_RET
            steam_orig_to_new_idx[off] = len(new_insns)
            copied = Instruction(
                off, ins.kind, ins.raw, ins.op_type, ins.op_module, ins.op_code, ins.argc, ins.overload,
                jump_rel_offsets=list(ins.jump_rel_offsets),
                label="L_VIEW_RET",
            )
            new_insns.append(copied)
            i += 1
            continue

        # Default: copy instruction verbatim (attaching label if needed)
        steam_orig_to_new_idx[off] = len(new_insns)
        copied = Instruction(
            off,
            ins.kind,
            ins.raw,
            ins.op_type,
            ins.op_module,
            ins.op_code,
            ins.argc,
            ins.overload,
            jump_rel_offsets=list(ins.jump_rel_offsets),
            label=orig_label_targets.get(off),
        )
        new_insns.append(copied)
        i += 1

    # Compute exact new offsets & orig_offset_map
    new_offsets: List[int] = []
    cur = 0
    for ins in new_insns:
        new_offsets.append(cur)
        cur += len(ins.raw)
    orig_offset_map = {orig_off: new_offsets[idx] for orig_off, idx in steam_orig_to_new_idx.items()}

    rebuilt = assemble_scenario(sc, new_insns, orig_offset_map)
    verify_insns = parse_bytecode(rebuilt.bytecode)
    errs = validate_instructions(rebuilt, verify_insns)
    if errs:
        raise RuntimeError(f"SEEN9033 post-assembly validation failed: {errs[:5]}")

    repacked = rebuilt.to_raw()
    reparsed = Scenario.parse_raw(repacked)
    assert reparsed.bytecode == rebuilt.bytecode, "SEEN9033 LZSS round-trip mismatch!"
    print(f"SEEN9033 OK: {len(sc.bytecode)}B -> {len(rebuilt.bytecode)}B ({len(verify_insns)} insns), validated & round-trip verified.")
    return repacked


def main() -> None:
    gallery_map = json.loads(GALLERY_MAP_PATH.read_text(encoding="utf-8"))
    build_mode_cgm(gallery_map)

    # Load existing stage\Seen.txt (preserving all 7 Phase 1 patched scenarios!)
    arc = SeenArchive.from_file(STAGE_SEEN)
    assert len(arc.scenarios) == 183
    # Always source vanilla SEEN9033 from Steam so this script is 100% idempotent!
    steam_arc = SeenArchive.from_file(paths.vanilla_steam_file("Seen.txt"))
    arc.scenarios[9033] = patch_seen9033(steam_arc.scenarios[9033])
    arc.write(STAGE_SEEN)

    # Reload and verify all 8 patched scenarios (7 Phase 1 + SEEN9033)
    reloaded = SeenArchive.from_file(STAGE_SEEN)
    assert len(reloaded.scenarios) == 183
    for sid in [628, 629, 630, 701, 702, 814, 5007, 9033]:
        sc = Scenario.parse_raw(reloaded.scenarios[sid])
        insns = parse_bytecode(sc.bytecode)
        errs = validate_instructions(sc, insns)
        assert not errs, f"Reload validation failed on SEEN{sid:04d}: {errs[:3]}"
    print(f"SUCCESS! Phase 2A packed into {STAGE_SEEN} ({STAGE_SEEN.stat().st_size:,} bytes) + {STAGE_MODE_CGM}.")


if __name__ == "__main__":
    main()
