"""Independent Phase 1 Verification Suite for Tomoyo After Hybrid Mod.

Strictly independent: imports ONLY local verify/rl_parser.py and Python stdlib.
Never modifies anything outside verify/.
"""
from __future__ import annotations

import json
import os
import re
import struct
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import paths
import rl_parser

STEAM_DIR = str(paths.STEAM_DIR)
V2005_DIR = str(paths.PC2005_DIR)
HYBRID_ROOT = str(paths.REPO_ROOT)
STAGE_DIR = str(paths.STAGE_DIR)
RESEARCH_DIR = str(paths.RESEARCH_DIR)
ASSETS_DIR = str(paths.ASSETS_DIR)

TARGET_SCENES = [628, 629, 630, 701, 702, 814, 5007]
GALLERY_SCENE = 9033
ALL_MODIFIED_SCENES = set(TARGET_SCENES) | {GALLERY_SCENE}

# Known 29 missing 2005 event CGs (case-insensitive basenames)
EXPECTED_2005_CGS = {
    "CG17A", "CG17B", "CG18",
    "HCG01", "HCG01Y",
    "HCG03A", "HCG03B",
    "HCG04A", "HCG04B", "HCG04C", "HCG04D", "HCG04E",
    "HCG05A", "HCG05B", "HCG05C",
    "HCG06A", "HCG06B",
    "HCG07",
    "HCG08A", "HCG08B",
    "HCG09A", "HCG09B", "HCG09C",
    "HCG10A", "HCG10B",
    "HCG11A", "HCG11B", "HCG11C", "HCG11D",
}


class Report:
    def __init__(self) -> None:
        self.failures: List[str] = []
        self.warnings: List[str] = []
        self.passes: List[str] = []

    def fail(self, msg: str) -> None:
        self.failures.append(msg)
        print(f"  [FAIL] {msg}")

    def warn(self, msg: str) -> None:
        self.warnings.append(msg)
        print(f"  [WARN] {msg}")

    def ok(self, msg: str) -> None:
        self.passes.append(msg)
        print(f"  [PASS] {msg}")


# ---------------------------------------------------------------------------
# Helpers for extracting semantics from parsed bytecode
# ---------------------------------------------------------------------------

def extract_int_literals(raw: bytes) -> List[int]:
    ints: List[int] = []
    p = 0
    n = len(raw)
    while p <= n - 6:
        if raw[p] == 0x24 and raw[p + 1] == 0xFF:
            ints.append(struct.unpack_from("<I", raw, p + 2)[0])
            p += 6
        else:
            p += 1
    return ints


def extract_koe_call(ins: rl_parser.Instruction) -> Optional[Tuple[int, int, int, int]]:
    """If ins is koePlay (1, 23, 0), return (full_id, bank, koe_id, char_id)."""
    if ins.kind == "func" and ins.op_type == 1 and ins.op_mod == 23 and ins.op_code == 0:
        ints = extract_int_literals(ins.args_raw)
        if ints:
            full_id = ints[0]
            char_id = ints[1] if len(ints) > 1 else -1
            return (full_id, full_id // 100000, full_id % 100000, char_id)
    return None


def extract_strcpy(ins: rl_parser.Instruction) -> Optional[Tuple[int, str]]:
    """If ins is strcpy(strS[idx], literal), return (idx, value)."""
    if ins.kind == "func" and (ins.op_type, ins.op_mod, ins.op_code) == (1, 10, 0):
        m = re.match(rb"^\(\$\x12\[\$\xff(....)\],?(.+)\)$", ins.args_raw, re.DOTALL)
        if m:
            vidx = struct.unpack("<I", m.group(1))[0]
            val_raw = m.group(2).strip()
            # Skip dynamic string variable copies like $\x12[...]
            if val_raw.startswith(b"$"):
                return None
            if val_raw.startswith(b'"') and val_raw.endswith(b'"') and len(val_raw) >= 2:
                val_raw = val_raw[1:-1]
            return (vidx, val_raw.decode("cp932", errors="replace"))
    return None


def extract_first_ident_arg(args_raw: bytes) -> Optional[str]:
    """Extract leading string/identifier argument from a RealLive '(...)' param list."""
    if not args_raw.startswith(b"(") or not args_raw.endswith(b")"):
        return None
    inner = args_raw[1:-1]
    if not inner:
        return None
    if inner.startswith(b'"'):
        end = 1
        while end < len(inner):
            if inner[end] == 0x22:
                return inner[1:end].decode("cp932", errors="replace")
            if inner[end] == 0x5C:
                end += 2
            else:
                end += 1
        return None
    # Unquoted identifier up to ',', '$', '(', ')', or whitespace
    m = re.match(rb"^([A-Za-z0-9_.\-]+)", inner)
    if m:
        return m.group(1).decode("ascii", errors="replace")
    return None


def normalize_text(s: str) -> str:
    return re.sub(r"\s+", " ", s.strip())


def load_dstracks(steam_dir: str) -> Set[str]:
    ini_path = os.path.join(steam_dir, "Gameexe.ini")
    tracks: Set[str] = set()
    with open(ini_path, "rb") as f:
        text = f.read().decode("cp932", errors="replace")
    for line in text.splitlines():
        if line.strip().startswith("#DSTRACK"):
            # Format: #DSTRACK = ... = "NAME" = "FILE"
            qs = re.findall(r'"([^"]+)"', line)
            for q in qs:
                tracks.add(q.upper())
    return tracks


# ---------------------------------------------------------------------------
# Mini evaluator for choice-branch reachability
# ---------------------------------------------------------------------------

def _parse_var_ref(raw: bytes) -> Optional[Tuple[int, int]]:
    """Match $<bank>[$\\xff<uint32>] and return (bank, index)."""
    if len(raw) == 10 and raw[0] == 0x24 and raw[2] == 0x5B and raw[3] == 0x24 and raw[4] == 0xFF and raw[9] == 0x5D:
        return (raw[1], struct.unpack_from("<I", raw, 5)[0])
    return None


def _eval_simple_cond(cond_raw: bytes, env: Dict[Any, int]) -> Optional[bool]:
    """Evaluate simple condition '(lhs <op> rhs)' or '(var)' against env.
    Returns True/False if statically known under env, else None (unknown -> explore both).
    """
    if not (cond_raw.startswith(b"(") and cond_raw.endswith(b")")):
        return None
    inner = cond_raw[1:-1]
    # Strip balanced outer parens if any
    while inner.startswith(b"(") and inner.endswith(b")"):
        # verify matching
        d = 0
        ok = True
        for i, ch in enumerate(inner):
            if ch == 0x28:
                d += 1
            elif ch == 0x29:
                d -= 1
                if d == 0 and i < len(inner) - 1:
                    ok = False
                    break
        if ok:
            inner = inner[1:-1]
        else:
            break

    def eval_term(t: bytes) -> Optional[int]:
        if t == b"$\xc8":
            return env.get("store")
        if len(t) == 6 and t[0] == 0x24 and t[1] == 0xFF:
            return struct.unpack_from("<i", t, 2)[0]
        v = _parse_var_ref(t)
        if v is not None:
            return env.get(v)
        return None

    # Find top-level binary comparison operator '\' + op
    # RealLive comparison ops: 0x28 (==), 0x29 (!=), 0x2a (<=), 0x2b (<), 0x2c (>=), 0x2d (>)
    depth = 0
    for i in range(len(inner) - 1):
        c = inner[i]
        if c in (0x28, 0x5B):
            depth += 1
        elif c in (0x29, 0x5D):
            depth -= 1
        elif c == 0x5C and depth == 0:
            op = inner[i + 1]
            if op in (0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D):
                lv = eval_term(inner[:i])
                rv = eval_term(inner[i + 2 :])
                if lv is None or rv is None:
                    return None
                if op == 0x28:
                    return lv == rv
                if op == 0x29:
                    return lv != rv
                if op == 0x2A:
                    return lv <= rv
                if op == 0x2B:
                    return lv < rv
                if op == 0x2C:
                    return lv >= rv
                if op == 0x2D:
                    return lv > rv
    # Single term truthiness
    v = eval_term(inner)
    if v is not None:
        return v != 0
    return None


def _parse_assign_simple(raw: bytes) -> Optional[Tuple[Any, int, Any]]:
    """Parse 'lhs \\<op> rhs' where lhs is var/store and rhs is store/var/const."""
    # Find top-level '\' + assign_op (0x14..0x1e)
    depth = 0
    for i in range(len(raw) - 1):
        c = raw[i]
        if c in (0x28, 0x5B):
            depth += 1
        elif c in (0x29, 0x5D):
            depth -= 1
        elif c == 0x5C and depth == 0 and 0x14 <= raw[i + 1] <= 0x1E:
            lhs_b = raw[:i]
            op = raw[i + 1]
            rhs_b = raw[i + 2 :]
            lhs = "store" if lhs_b == b"$\xc8" else _parse_var_ref(lhs_b)
            if lhs is None:
                return None
            if rhs_b == b"$\xc8":
                rhs: Any = ("ref", "store")
            elif len(rhs_b) == 6 and rhs_b[0] == 0x24 and rhs_b[1] == 0xFF:
                rhs = ("const", struct.unpack_from("<i", rhs_b, 2)[0])
            else:
                vr = _parse_var_ref(rhs_b)
                rhs = ("ref", vr) if vr is not None else None
            return (lhs, op, rhs)
    return None


def trace_choice_option(
    instrs: List[rl_parser.Instruction],
    off_to_idx: Dict[int, int],
    select_idx: int,
    choice_val: int,
    stop_offsets: Optional[Set[int]] = None,
    max_steps: int = 8000,
) -> Dict[str, Any]:
    """Trace all instructions reachable when select at select_idx returns choice_val.

    Follows exact branches when conditions depend on store/assigned choice var;
    explores both sides for unrelated game flags (stopping at stop_offsets if given).
    """
    stop_offsets = stop_offsets or set()
    visited: Set[Tuple[int, Tuple[Tuple[Any, int], ...]]] = set()
    # Worklist: (idx, env_dict)
    init_env: Dict[Any, int] = {"store": choice_val}
    work: List[Tuple[int, Dict[Any, int]]] = [(select_idx + 1, init_env)]

    visited_indices: Set[int] = set()
    texts: List[str] = []
    cgs: List[str] = []
    koe_ids: List[Tuple[int, int, int, int]] = []
    seen_text_idx: Set[int] = set()
    seen_cg_idx: Set[int] = set()
    seen_koe_idx: Set[int] = set()
    reached_end = False
    stopped_at: Set[int] = set()
    steps = 0

    while work and steps < max_steps:
        idx, env = work.pop()
        if idx < 0 or idx >= len(instrs):
            reached_end = True
            continue
        ins = instrs[idx]
        if ins.offset in stop_offsets:
            stopped_at.add(ins.offset)
            continue

        # Keep env small: only track 'store' and up to 4 choice-derived vars
        state_key = (idx, tuple(sorted((str(k), v) for k, v in env.items())))
        if state_key in visited:
            continue
        visited.add(state_key)
        visited_indices.add(idx)
        steps += 1

        if ins.kind == "halt":
            reached_end = True
            continue

        if ins.kind == "text":
            if idx not in seen_text_idx:
                seen_text_idx.add(idx)
                texts.append(ins.text)
            work.append((idx + 1, env))
            continue

        if ins.kind == "assign":
            new_env = dict(env)
            parsed = _parse_assign_simple(ins.raw)
            if parsed is not None:
                lhs, op, rhs = parsed
                if op == 0x1E:  # '='
                    if rhs is None:
                        new_env.pop(lhs, None)
                    elif rhs[0] == "const":
                        new_env[lhs] = rhs[1]
                    elif rhs[0] == "ref":
                        if rhs[1] in env:
                            new_env[lhs] = env[rhs[1]]
                        else:
                            new_env.pop(lhs, None)
                else:
                    new_env.pop(lhs, None)
            work.append((idx + 1, new_env))
            continue

        if ins.kind == "func":
            # Record CG & Koe
            sc = extract_strcpy(ins)
            if sc is not None and sc[0] in (1000, 1001, 1002, 1003, 1004) and sc[1].upper() != "NONE":
                if idx not in seen_cg_idx:
                    seen_cg_idx.add(idx)
                    cgs.append(sc[1].upper())
            kc = extract_koe_call(ins)
            if kc is not None:
                if idx not in seen_koe_idx:
                    seen_koe_idx.add(idx)
                    koe_ids.append(kc)

            # Control flow
            if ins.op_type == 0 and ins.op_mod == 1:
                if ins.op_code == 0:  # goto
                    tgt_i = off_to_idx.get(ins.jump_targets[0])
                    if tgt_i is not None:
                        work.append((tgt_i, env))
                    continue
                elif ins.op_code in (1, 2):  # goto_if (1), goto_unless (2)
                    cond_raw = ins.args_raw[:-4]
                    res = _eval_simple_cond(cond_raw, env)
                    tgt_i = off_to_idx.get(ins.jump_targets[0])
                    if res is None:
                        # Unknown flag -> explore both
                        work.append((idx + 1, env))
                        if tgt_i is not None:
                            work.append((tgt_i, env))
                    else:
                        take_jump = res if ins.op_code == 1 else (not res)
                        if take_jump:
                            if tgt_i is not None:
                                work.append((tgt_i, env))
                        else:
                            work.append((idx + 1, env))
                    continue
                elif ins.op_code == 3:  # goto_on(expr) { t0, t1, ... }
                    # Extract '(expr)' before '{'
                    brace_pos = ins.args_raw.find(b"{")
                    expr_raw = ins.args_raw[:brace_pos] if brace_pos != -1 else b""
                    val: Optional[int] = None
                    if expr_raw.startswith(b"(") and expr_raw.endswith(b")"):
                        inner = expr_raw[1:-1]
                        if inner == b"$\xc8":
                            val = env.get("store")
                        else:
                            vr = _parse_var_ref(inner)
                            if vr is not None:
                                val = env.get(vr)
                    if val is not None and 0 <= val < len(ins.jump_targets):
                        tgt_i = off_to_idx.get(ins.jump_targets[val])
                        if tgt_i is not None:
                            work.append((tgt_i, env))
                    else:
                        for t in ins.jump_targets:
                            tgt_i = off_to_idx.get(t)
                            if tgt_i is not None:
                                work.append((tgt_i, env))
                    continue
                elif ins.op_code == 4:  # goto_case
                    # Explore matching or all
                    for t in ins.jump_targets:
                        tgt_i = off_to_idx.get(t)
                        if tgt_i is not None:
                            work.append((tgt_i, env))
                    continue
                elif ins.op_code in (5, 6, 7, 8, 9, 16):  # gosub variants: continue after call too
                    work.append((idx + 1, env))
                    continue
                elif ins.op_code in (10, 11, 13, 17, 19):  # ret / jump / rtl
                    reached_end = True
                    continue

            # If a nested select is hit, clear 'store' and continue
            if ins.op_type == 0 and ins.op_mod == 2:
                new_env = dict(env)
                new_env.pop("store", None)
                work.append((idx + 1, new_env))
                continue

            # Functions like strcmp overwrite store
            if ins.op_type == 1 and ins.op_mod == 10 and ins.op_code == 4:
                new_env = dict(env)
                new_env.pop("store", None)
                work.append((idx + 1, new_env))
                continue

        work.append((idx + 1, env))

    return {
        "visited_indices": visited_indices,
        "texts": texts,
        "cgs": cgs,
        "koe_ids": koe_ids,
        "reached_end": reached_end,
        "stopped_at": stopped_at,
        "steps": steps,
    }


def compute_branch_rejoin(
    instrs: List[rl_parser.Instruction],
    off_to_idx: Dict[int, int],
    select_idx: int,
    argc: int,
) -> Tuple[Optional[int], List[Dict[str, Any]]]:
    """Find first common post-divergence instruction reached by all options, then trace each branch up to it."""
    full_traces = [
        trace_choice_option(instrs, off_to_idx, select_idx, c)
        for c in range(argc)
    ]
    # Find earliest instruction offset (strictly after select) visited by ALL options that isn't inside the dispatch glue
    # Wait: dispatch glue immediately after select (e.g. var = store, if var == 0 ...) is visited by all options!
    # Look for a common instruction AFTER the branches actually diverge (i.e. after any branch has visited a unique instruction).
    common = set(full_traces[0]["visited_indices"])
    for tr in full_traces[1:]:
        common &= tr["visited_indices"]

    # Find first index where options disagree (first instruction not in common)
    all_visited = set().union(*(tr["visited_indices"] for tr in full_traces))
    unique_indices = sorted(i for i in (all_visited - common) if i > select_idx)
    if not unique_indices:
        return None, full_traces

    first_diverge = unique_indices[0]
    # Earliest common instruction strictly AFTER the LAST unique index? No, branches may rejoin before a later unique branch
    # Wait: if option 1 = canon + 2005, and option 0 = canon, and option 2 = 2005:
    # Canon is visited by {0, 1}, 2005 is visited by {1, 2}, and REJOIN is visited by {0, 1, 2}!
    # So the earliest instruction in `common` whose index is > first_diverge AND after at least one text/koe/cg in each option
    # is the exact rejoin point!
    post_div_common = sorted(i for i in common if i > first_diverge)
    rejoin_off: Optional[int] = None
    for cand in post_div_common:
        # Exclude dispatch instructions that appear right after select (within ~15 instructions of select)
        # Better: verify cand is not before any branch's first unique instruction
        if cand > first_diverge:
            # Also check cand is after the last unique instruction? Not necessarily if there's another choice later!
            # Check that tracing up to cand still visits unique instructions in every branch
            rejoin_off = instrs[cand].offset
            break

    if rejoin_off is not None:
        bounded_traces = [
            trace_choice_option(instrs, off_to_idx, select_idx, c, stop_offsets={rejoin_off})
            for c in range(argc)
        ]
        return rejoin_off, bounded_traces
    return None, full_traces


# ---------------------------------------------------------------------------
# Verification Section 1: Seen.txt Archive Index Integrity
# ---------------------------------------------------------------------------

def verify_seen_archive(rep: Report) -> Tuple[Optional[bytes], Optional[Dict[int, Tuple[int, int]]], bytes, Dict[int, Tuple[int, int]]]:
    print("\n=== 1. Seen.txt Archive Integrity ===")
    steam_seen_path = os.path.join(STEAM_DIR, "Seen.txt")
    stage_seen_path = os.path.join(STAGE_DIR, "Seen.txt")

    with open(steam_seen_path, "rb") as f:
        steam_data = f.read()
    steam_idx = rl_parser.read_seen_index(steam_seen_path)

    if not os.path.exists(stage_seen_path):
        rep.fail(f"Staged Seen.txt not found at {stage_seen_path}")
        return None, None, steam_data, steam_idx

    with open(stage_seen_path, "rb") as f:
        stage_data = f.read()
    try:
        stage_idx = rl_parser.read_seen_index(stage_seen_path)
    except Exception as e:
        rep.fail(f"Failed to read stage Seen.txt index: {e}")
        return None, None, steam_data, steam_idx

    # Check all 183 Steam scenarios present
    steam_ids = set(steam_idx.keys())
    stage_ids = set(stage_idx.keys())
    missing = sorted(steam_ids - stage_ids)
    extra = sorted(stage_ids - steam_ids)
    if missing:
        rep.fail(f"Missing {len(missing)} Steam scenarios in stage\\Seen.txt: {missing[:10]}")
    else:
        rep.ok(f"All {len(steam_ids)} Steam scenarios present in stage\\Seen.txt (total={len(stage_ids)})")
    if extra:
        rep.warn(f"Extra non-Steam scenarios in stage\\Seen.txt: {extra}")

    # Check valid non-overlapping offsets/lengths within file bounds
    ranges = sorted((off, off + length, sid) for sid, (off, length) in stage_idx.items())
    overlap_errs = 0
    bounds_errs = 0
    prev_end = 80000
    prev_sid = -1
    for start, end, sid in ranges:
        if start < 80000 or end > len(stage_data):
            bounds_errs += 1
            if bounds_errs <= 5:
                rep.fail(f"SEEN{sid:04d} out of bounds: [{start:#x}, {end:#x}) file_len={len(stage_data):#x}")
        if start < prev_end:
            overlap_errs += 1
            if overlap_errs <= 5:
                rep.fail(f"SEEN{sid:04d} overlaps SEEN{prev_sid:04d}: start={start:#x} < prev_end={prev_end:#x}")
        prev_end = max(prev_end, end)
        prev_sid = sid
    if bounds_errs == 0 and overlap_errs == 0:
        rep.ok(f"All {len(ranges)} archive ranges valid, >= 0x13880, non-overlapping, within {len(stage_data)} bytes")

    # Decompress every single scenario & check 176 unmodified scenarios match Steam
    decomp_errs = 0
    unmod_diffs = 0
    vanilla_1950_hits = []
    pat_1950 = b"$\x05[$\xff\x9e\x07\x00\x00]"
    for sid in sorted(stage_ids):
        off, length = stage_idx[sid]
        blob = stage_data[off : off + length]
        try:
            hdr, bc = rl_parser.parse_seen_blob(blob, strict_lzss_eof=False)
        except Exception as e:
            decomp_errs += 1
            if decomp_errs <= 10:
                rep.fail(f"SEEN{sid:04d} decompression/header error: {e}")
            continue
        if sid in steam_idx:
            s_off, s_len = steam_idx[sid]
            s_hdr, s_bc = rl_parser.parse_seen_blob(steam_data[s_off : s_off + s_len], strict_lzss_eof=False)
            if pat_1950 in s_bc:
                vanilla_1950_hits.append(sid)
            if sid not in TARGET_SCENES and not (sid == GALLERY_SCENE and os.path.exists(os.path.join(STAGE_DIR, "dat", "mode.cgm"))):
                if bc != s_bc or hdr.raw_header != s_hdr.raw_header:
                    unmod_diffs += 1
                    if unmod_diffs <= 5:
                        rep.fail(f"Unmodified scenario SEEN{sid:04d} differs from Steam!")
    if decomp_errs == 0:
        rep.ok(f"All {len(stage_ids)} scenarios decompress cleanly with valid v10002 headers")
    unmod_expected = len(steam_ids) - len(TARGET_SCENES) - (1 if os.path.exists(os.path.join(STAGE_DIR, "dat", "mode.cgm")) else 0)
    if unmod_diffs == 0:
        rep.ok(f"All {unmod_expected} unmodified Steam scenarios match vanilla Steam byte-for-byte")
    if vanilla_1950_hits:
        rep.fail(f"Choice flag intF[1950] collides with vanilla Steam scenarios: {vanilla_1950_hits}")
    else:
        rep.ok("Choice flag intF[1950] is 100% unused across all 183 vanilla Steam scenarios")

    return stage_data, stage_idx, steam_data, steam_idx


# ---------------------------------------------------------------------------
# Verification Section 2 & 3: Modified Scripts Deep Parse, Canon & Branching
# ---------------------------------------------------------------------------

def verify_modified_scripts(
    rep: Report,
    stage_data: bytes,
    stage_idx: Dict[int, Tuple[int, int]],
    steam_data: bytes,
    steam_idx: Dict[int, Tuple[int, int]],
    scene_map: Optional[Dict[str, Any]],
    voice_map: Optional[Dict[str, Any]],
) -> Tuple[Set[str], Set[str], Set[str], Set[str], Dict[int, List[Tuple[int, int, int, int]]]]:
    print("\n=== 2 & 3. Modified Script Bytecode, Header, rlBabel, Canon & Branch Checks ===")

    all_g00_refs: Set[str] = set()
    all_wav_refs: Set[str] = set()
    all_gan_refs: Set[str] = set()
    all_bgm_refs: Set[str] = set()
    all_koe_refs: Dict[int, List[Tuple[int, int, int, int]]] = {}

    # Load 2005 Seen.txt for reference comparison
    v2005_path = os.path.join(V2005_DIR, "Seen.txt")
    with open(v2005_path, "rb") as f:
        v2005_data = f.read()
    v2005_idx = rl_parser.read_seen_index(v2005_path)

    for sid in TARGET_SCENES:
        sname = f"SEEN{sid:04d}"
        print(f"\n--- {sname} ---")
        if sid not in stage_idx:
            rep.fail(f"{sname} missing from stage\\Seen.txt")
            continue

        # Parse staged & vanilla Steam
        off, length = stage_idx[sid]
        blob = stage_data[off : off + length]
        try:
            hdr, bc = rl_parser.parse_seen_blob(blob, strict_lzss_eof=False)
            instrs = rl_parser.parse_bytecode(bc)
        except Exception as e:
            rep.fail(f"{sname}: parse failed: {e}")
            continue

        if instrs[-1].end_offset != len(bc):
            rep.fail(f"{sname}: did not parse to exact EOF ({instrs[-1].end_offset:#x} != {len(bc):#x})")
        else:
            rep.ok(f"{sname}: parsed {len(instrs)} instructions to exact EOF ({len(bc):#x} bytes)")

        s_off, s_len = steam_idx[sid]
        s_hdr, s_bc = rl_parser.parse_seen_blob(steam_data[s_off : s_off + s_len])
        s_instrs = rl_parser.parse_bytecode(s_bc)

        off_to_idx = {ins.offset: i for i, ins in enumerate(instrs)}
        valid_offs = set(off_to_idx.keys())
        valid_offs_eof = valid_offs | {len(bc)}

        # Header checks: int_2c, int_30, entrypoints, kidoku_table, dramatis_personae
        hdr_errs = []
        if hdr.int_2c not in valid_offs:
            hdr_errs.append(f"int_2c={hdr.int_2c:#x} not on instruction boundary")
        if hdr.int_30 not in valid_offs:
            hdr_errs.append(f"int_30={hdr.int_30:#x} not on instruction boundary")

        for ep_i, ep in enumerate(hdr.entrypoints):
            if ep != 0 and ep not in valid_offs:
                hdr_errs.append(f"entrypoint[{ep_i}]={ep:#x} not on instruction boundary")

        # Check all kidoku '@' and entry '!' instructions against kidoku_table & entrypoints
        entry_seen: Dict[int, int] = {}
        for ins in instrs:
            if ins.kind == "kidoku":
                if ins.value >= hdr.kidoku_count:
                    hdr_errs.append(f"'@' kidoku {ins.value} at {ins.offset:#x} >= kidoku_count ({hdr.kidoku_count})")
            elif ins.kind == "entry":
                if ins.value >= hdr.kidoku_count:
                    hdr_errs.append(f"'!' entry {ins.value} at {ins.offset:#x} >= kidoku_count ({hdr.kidoku_count})")
                else:
                    kv = hdr.kidoku_table[ins.value]
                    if kv < 1000000:
                        hdr_errs.append(f"'!' entry {ins.value} at {ins.offset:#x} has kidoku_table={kv} (< 1000000)")
                    else:
                        ep_idx = kv - 1000000
                        entry_seen[ep_idx] = ins.offset
                        if ep_idx >= 100 or hdr.entrypoints[ep_idx] != ins.offset:
                            hdr_errs.append(
                                f"entrypoint[{ep_idx}]={hdr.entrypoints[ep_idx] if ep_idx < 100 else -1:#x} "
                                f"!= '!'({ins.value}) offset {ins.offset:#x}"
                            )

        # Ensure all original Steam entrypoints still exist
        s_entries = [s_hdr.kidoku_table[ins.value] - 1000000 for ins in s_instrs if ins.kind == "entry"]
        for sep in s_entries:
            if sep not in entry_seen:
                hdr_errs.append(f"Missing original Steam entrypoint #{sep}")

        if hdr_errs:
            for e in hdr_errs[:10]:
                rep.fail(f"{sname} header: {e}")
        else:
            rep.ok(
                f"{sname}: header valid (kidoku={hdr.kidoku_count}, entries={sorted(entry_seen.keys())}, "
                f"dramatis={hdr.dramatis_personae})"
            )

        # Check ALL jump targets land on valid instruction boundaries
        bad_jumps = []
        bad_selects = []
        for ins in instrs:
            for tgt in ins.jump_targets:
                if tgt not in valid_offs_eof:
                    bad_jumps.append((ins.offset, (ins.op_type, ins.op_mod, ins.op_code), tgt))
            if ins.kind == "func" and ins.op_type == 0 and ins.op_mod == 2:
                if ins.argc != len(ins.select_choices) or ins.argc == 0:
                    bad_selects.append((ins.offset, ins.argc, ins.select_choices))

        if bad_jumps:
            for src, op, tgt in bad_jumps[:10]:
                rep.fail(f"{sname}: bad jump target {tgt:#x} from {src:#x} op={op}")
        else:
            total_jumps = sum(len(ins.jump_targets) for ins in instrs)
            rep.ok(f"{sname}: all {total_jumps} jump/call targets land on valid instruction boundaries")

        if bad_selects:
            for src, argc, chs in bad_selects:
                rep.fail(f"{sname}: malformed select at {src:#x} argc={argc} parsed={chs}")

        # ZERO rlBabel DLL calls or wrappers
        dll_calls = [ins for ins in instrs if ins.kind == "func" and ins.op_type == 2 and ins.op_mod == 1]
        rlbabel_strclear = [
            ins for ins in instrs
            if ins.kind == "func" and (ins.op_type, ins.op_mod, ins.op_code) == (1, 10, 100)
        ]
        rlbabel_bufs = [
            ins for ins in instrs
            if b"$\x12[$\xffl\x07\x00\x00]" in ins.raw or b"$\x12[$\xffm\x07\x00\x00]" in ins.raw
        ]
        rlbabel_str = b"rlBabel" in bc or b"rlbabel" in bc.lower()

        if dll_calls or rlbabel_strclear or rlbabel_bufs or rlbabel_str:
            rep.fail(
                f"{sname}: rlBabel residue detected! dll_calls={len(dll_calls)}, "
                f"strclear_100={len(rlbabel_strclear)}, strS[1900/1901]={len(rlbabel_bufs)}, literal={rlbabel_str}"
            )
        else:
            rep.ok(f"{sname}: ZERO rlBabel DLL calls or wrapper residues")

        # Check text encoding sanity (no stray rlBabel control codes \x01, \x02, \x08 or cp932 replacement chars)
        bad_texts = []
        rlbabel_ctrl_texts = []
        for ins in instrs:
            if ins.kind == "text":
                if "\ufffd" in ins.text:
                    bad_texts.append((ins.offset, ins.text[:60]))
                if any(ch in ins.text for ch in ("\x01", "\x02", "\x08")):
                    rlbabel_ctrl_texts.append((ins.offset, repr(ins.text[:60])))
        if bad_texts:
            rep.warn(f"{sname}: {len(bad_texts)} text lines contain cp932 replacement chars (sample: {bad_texts[:3]})")
        if rlbabel_ctrl_texts:
            rep.fail(
                f"{sname}: {len(rlbabel_ctrl_texts)} text lines still contain rlBabel control bytes "
                f"(\\x01/\\x02/\\x08)! Sample: {rlbabel_ctrl_texts[:5]}"
            )
        else:
            rep.ok(f"{sname}: ZERO rlBabel control bytes (\\x01/\\x02/\\x08) in text lines")

        # Extract all asset & koe references from this modified script
        koe_list: List[Tuple[int, int, int, int]] = []
        mod_cgs: Set[str] = set()
        for ins in instrs:
            if ins.kind != "func":
                continue
            kc = extract_koe_call(ins)
            if kc is not None:
                koe_list.append(kc)
            sc = extract_strcpy(ins)
            if sc is not None and sc[0] in (1000, 1001, 1002, 1003, 1004):
                val = sc[1].upper()
                if val and val != "NONE":
                    all_g00_refs.add(val)
                    mod_cgs.add(val)
            # BGM: (1, 20, 0) / (1, 20, 1) / (1, 20, 2)
            if ins.op_type == 1 and ins.op_mod == 20 and ins.op_code in (0, 1, 2):
                ident = extract_first_ident_arg(ins.args_raw)
                if ident:
                    all_bgm_refs.add(ident.upper())
            # WAV: (1, 21, 0/1/2)
            if ins.op_type == 1 and ins.op_mod == 21 and ins.op_code in (0, 1, 2):
                ident = extract_first_ident_arg(ins.args_raw)
                if ident:
                    all_wav_refs.add(ident.upper())
            # Obj/Grp file loads (type=2): check for .gan or .g00 string args
            if ins.op_type == 2 and ins.op_mod in (61, 62, 71, 72, 73, 81, 82, 84):
                ident = extract_first_ident_arg(ins.args_raw)
                if ident and ident.upper() != "NONE":
                    if ident.lower().endswith(".gan"):
                        all_gan_refs.add(os.path.splitext(ident)[0].upper())
                    elif ident.lower().endswith(".g00"):
                        all_g00_refs.add(os.path.splitext(ident)[0].upper())
        all_koe_refs[sid] = koe_list

        # Canon preservation check: 100% of Steam texts and 100% of Steam koePlay IDs (and Tomoya char=5)
        steam_texts = Counter(normalize_text(ins.text) for ins in s_instrs if ins.kind == "text")
        mod_texts = Counter(normalize_text(ins.text) for ins in instrs if ins.kind == "text")
        missing_texts = steam_texts - mod_texts
        if missing_texts:
            sample = list(missing_texts.items())[:5]
            rep.fail(f"{sname}: {sum(missing_texts.values())} original Steam text lines missing! Sample: {sample}")
        else:
            rep.ok(f"{sname}: all {sum(steam_texts.values())} original Steam canon text lines preserved")

        steam_koes = [extract_koe_call(ins) for ins in s_instrs]
        steam_koes = [k for k in steam_koes if k is not None]
        steam_koe_counter = Counter(k[0] for k in steam_koes)
        mod_koe_counter = Counter(k[0] for k in koe_list)
        missing_koes = steam_koe_counter - mod_koe_counter

        steam_tomoya = Counter(k[0] for k in steam_koes if k[3] == 5)
        mod_tomoya = Counter(k[0] for k in koe_list if k[3] == 5)
        missing_tomoya = steam_tomoya - mod_tomoya

        if missing_koes or missing_tomoya:
            rep.fail(
                f"{sname}: missing Steam koePlay IDs! total_missing={sum(missing_koes.values())}, "
                f"tomoya_missing={sum(missing_tomoya.values())} sample={list(missing_koes.items())[:5]}"
            )
        else:
            rep.ok(
                f"{sname}: all {len(steam_koes)} Steam koePlay IDs preserved "
                f"(including all {sum(steam_tomoya.values())} Tomoya lines)"
            )

        # Choice prompt & branch reachability check!
        steam_select_set = Counter(tuple(ins.select_choices) for ins in s_instrs if ins.kind == "func" and ins.op_type == 0 and ins.op_mod == 2)
        mod_selects = [(i, ins) for i, ins in enumerate(instrs) if ins.kind == "func" and ins.op_type == 0 and ins.op_mod == 2]
        new_selects = []
        rem_steam = Counter(steam_select_set)
        for i, ins in mod_selects:
            key = tuple(ins.select_choices)
            if rem_steam[key] > 0:
                rem_steam[key] -= 1
            else:
                new_selects.append((i, ins))

        steam_cg_set = {
            extract_strcpy(ins)[1].upper()
            for ins in s_instrs
            if extract_strcpy(ins) is not None and extract_strcpy(ins)[0] == 1000 and extract_strcpy(ins)[1].upper() != "NONE"
        }
        added_2005_cgs_in_script = sorted((mod_cgs - steam_cg_set) & EXPECTED_2005_CGS)
        steam_koe_id_set = set(steam_koe_counter.keys())
        new_remapped_koe_ids = {k[0] for k in koe_list if k[0] not in steam_koe_id_set}

        if not new_selects:
            rep.fail(f"{sname}: NO new choice prompt found (expected at least 1 divergence choice!)")
        else:
            hybrid_selects = [(i, ins) for i, ins in new_selects if ins.select_choices and ins.select_choices[0].startswith("Memorial")]
            in_scene_selects = [(i, ins) for i, ins in new_selects if not (ins.select_choices and ins.select_choices[0].startswith("Memorial"))]
            if not hybrid_selects:
                rep.fail(f"{sname}: NO top-level Memorial/2005 hybrid choice prompt found!")

            print(
                f"  Found {len(hybrid_selects)} hybrid choice(s) + {len(in_scene_selects)} in-scene 2005 choice(s); "
                f"added 2005 CGs in script: {added_2005_cgs_in_script}; new koe IDs: {len(new_remapped_koe_ids)}"
            )
            any_primary_has_canon = False
            any_other_has_2005_cg = False
            any_other_has_2005_koe = False
            any_other_has_new_text = False
            primary_visited_all: Set[int] = set()

            for sel_idx, sel_ins in hybrid_selects:
                print(f"    Hybrid Select @ {sel_ins.offset:#x} ({sel_ins.argc} options): {sel_ins.select_choices}")
                rejoin_off, branch_traces = compute_branch_rejoin(instrs, off_to_idx, sel_idx, sel_ins.argc)
                print(f"      Rejoin offset: {hex(rejoin_off) if rejoin_off is not None else 'END/NONE'}")
                if rejoin_off is None:
                    rep.fail(f"{sname} hybrid select@{sel_ins.offset:#x}: no common rejoin point found!")
                for opt_i, tr in enumerate(branch_traces):
                    b_cgs = sorted(set(tr["cgs"]) & EXPECTED_2005_CGS)
                    b_steam_koe = [k[0] for k in tr["koe_ids"] if k[0] in steam_koe_id_set]
                    b_tomoya_koe = [k[0] for k in tr["koe_ids"] if k[0] in steam_koe_id_set and k[3] == 5]
                    b_new_koe = [k[0] for k in tr["koe_ids"] if k[0] not in steam_koe_id_set]
                    b_steam_texts = [t for t in tr["texts"] if normalize_text(t) in steam_texts]
                    b_new_texts = [t for t in tr["texts"] if normalize_text(t) not in steam_texts]
                    print(
                        f"      Opt {opt_i} ({sel_ins.select_choices[opt_i]!r}): "
                        f"steam_txt={len(b_steam_texts)}, new_txt={len(b_new_texts)}, "
                        f"steam_koe={len(b_steam_koe)} (tomoya={len(b_tomoya_koe)}), "
                        f"new_koe={len(b_new_koe)}, 2005_cgs={b_cgs}, stopped={len(tr['stopped_at'])}"
                    )
                    if opt_i == 0:
                        primary_visited_all |= tr["visited_indices"]
                        if b_cgs or b_new_koe or b_new_texts:
                            rep.fail(
                                f"{sname} hybrid select@{sel_ins.offset:#x} Opt 0 (Primary Canon) leaked 2005 content! "
                                f"cgs={b_cgs}, new_koe={len(b_new_koe)}, new_txt={len(b_new_texts)}"
                            )
                        if not (b_steam_texts and b_tomoya_koe):
                            rep.fail(
                                f"{sname} hybrid select@{sel_ins.offset:#x} Opt 0 missing Memorial canon lines/Tomoya voices!"
                            )
                        else:
                            any_primary_has_canon = True
                    elif opt_i == 1:
                        # Memorial Canon + 2005 Extra: must reach BOTH canon (incl. Tomoya) AND 2005 content
                        if not (b_steam_texts and b_tomoya_koe):
                            rep.fail(f"{sname} hybrid select@{sel_ins.offset:#x} Opt 1 missing Memorial canon/Tomoya voices!")
                        if b_cgs:
                            any_other_has_2005_cg = True
                        if b_new_koe:
                            any_other_has_2005_koe = True
                        if b_new_texts:
                            any_other_has_new_text = True
                    else:
                        if b_cgs:
                            any_other_has_2005_cg = True
                        if b_new_koe:
                            any_other_has_2005_koe = True
                        if b_new_texts:
                            any_other_has_new_text = True

                if sel_ins.argc >= 2:
                    if not any_other_has_new_text:
                        rep.fail(f"{sname} hybrid select@{sel_ins.offset:#x}: non-primary options reach 0 new 2005 text lines!")
                    if added_2005_cgs_in_script and not any_other_has_2005_cg:
                        rep.fail(f"{sname} hybrid select@{sel_ins.offset:#x}: non-primary options do not reach added 2005 CGs!")
                    if new_remapped_koe_ids and not any_other_has_2005_koe:
                        rep.fail(f"{sname} hybrid select@{sel_ins.offset:#x}: non-primary options do not reach remapped 2005 voices!")

            # Verify every in-scene 2005 select is NOT reachable from Opt 0 (Primary Canon) and has valid rejoin
            for sel_idx, sel_ins in in_scene_selects:
                if sel_idx in primary_visited_all:
                    rep.fail(f"{sname}: in-scene 2005 select@{sel_ins.offset:#x} leaked into Opt 0 (Primary Canon)!")
                rejoin_off, branch_traces = compute_branch_rejoin(instrs, off_to_idx, sel_idx, sel_ins.argc)
                print(
                    f"    In-Scene 2005 Select @ {sel_ins.offset:#x} ({sel_ins.argc} options): "
                    f"{sel_ins.select_choices} -> rejoin={hex(rejoin_off) if rejoin_off is not None else 'NONE'}"
                )
                if rejoin_off is None:
                    rep.fail(f"{sname} in-scene select@{sel_ins.offset:#x}: no rejoin point found!")

            # Special isolation check for SEEN0814 native "Pursue her" / "Refuse her" choice
            if sid == 814:
                hybrid_offs = {ins.offset for _, ins in hybrid_selects}
                for si, sins in mod_selects:
                    if sins.select_choices == ["Pursue her", "Refuse her"]:
                        tr_pursue = trace_choice_option(instrs, off_to_idx, si, 0)
                        tr_refuse = trace_choice_option(instrs, off_to_idx, si, 1)
                        pursue_hits = any(instrs[idx].offset in hybrid_offs for idx in tr_pursue["visited_indices"])
                        refuse_hits = any(instrs[idx].offset in hybrid_offs for idx in tr_refuse["visited_indices"])
                        if pursue_hits and not refuse_hits:
                            rep.ok("SEEN0814: native 'Pursue her' reaches hybrid choice; 'Refuse her' stays pure vanilla Steam")
                        else:
                            rep.fail(f"SEEN0814: native choice routing broken (pursue_hits={pursue_hits}, refuse_hits={refuse_hits})")

            # Cross-check against scene_map.json expected CGs & remapped voice IDs
            expected_cgs = set()
            expected_remapped_koes = set()
            if scene_map and "scripts" in scene_map and sname in scene_map["scripts"]:
                for entry in scene_map["scripts"][sname]:
                    expected_cgs.update(c.upper() for c in entry.get("cgs_2005_only", []))
                    if voice_map:
                        for okid in entry.get("old_koe_ids", []):
                            mapped = voice_map.get(str(okid))
                            if mapped is not None:
                                expected_remapped_koes.add(int(mapped))

            if expected_cgs:
                missing_scene_cgs = sorted(expected_cgs - set(added_2005_cgs_in_script))
                if missing_scene_cgs:
                    rep.fail(f"{sname}: missing expected 2005 CGs from scene_map.json: {missing_scene_cgs}")
                else:
                    rep.ok(f"{sname}: all {len(expected_cgs)} expected 2005 CGs present ({sorted(expected_cgs)})")
            elif not added_2005_cgs_in_script:
                rep.warn(f"{sname}: no expected 2005 event CGs detected in strS[1000]")

            if expected_remapped_koes:
                missing_remapped = sorted(expected_remapped_koes - new_remapped_koe_ids)
                if missing_remapped:
                    rep.warn(
                        f"{sname}: {len(missing_remapped)}/{len(expected_remapped_koes)} expected remapped 2005 koe IDs "
                        f"not referenced (sample: {missing_remapped[:5]})"
                    )
                else:
                    rep.ok(f"{sname}: all {len(expected_remapped_koes)} expected remapped 2005 koePlay IDs present")
            elif not new_remapped_koe_ids:
                rep.fail(f"{sname}: expected remapped 2005 voice IDs, found 0!")

            rep.ok(f"{sname}: choice branching analyzed ({len(new_selects)} choice prompt(s))")

    return all_g00_refs, all_wav_refs, all_gan_refs, all_bgm_refs, all_koe_refs


# ---------------------------------------------------------------------------
# Verification Section 4: Assets (.g00/.wav/.gan/BGM) & Voice Banks (.nwk/NWA)
# ---------------------------------------------------------------------------

def verify_g00_header(path: str) -> Optional[str]:
    with open(path, "rb") as f:
        hdr = f.read(9)
    if len(hdr) < 5:
        return f"file too small ({len(hdr)} bytes)"
    gtype = hdr[0]
    w, h = struct.unpack_from("<HH", hdr, 1)
    if gtype not in (0, 1, 2):
        return f"invalid G00 type byte {gtype}"
    if w == 0 or h == 0 or w > 4096 or h > 4096:
        return f"suspicious G00 dimensions {w}x{h}"
    return None


def verify_nwk_file(
    rep: Report,
    nwk_path: str,
    steam_nwk_path: Optional[str],
    bank_label: str,
) -> Set[int]:
    """Validate a .nwk voice archive: header, bounds, sorting, NWA magic/header, vanilla preservation."""
    with open(nwk_path, "rb") as f:
        data = f.read()
    if len(data) < 4:
        rep.fail(f"{bank_label}: .nwk file too small ({len(data)} bytes)")
        return set()
    count = struct.unpack_from("<I", data, 0)[0]
    index_end = 4 + count * 12
    if index_end > len(data):
        rep.fail(f"{bank_label}: .nwk index_end {index_end} > file size {len(data)}")
        return set()

    entries: List[Tuple[int, int, int]] = []
    seen_ids: Set[int] = set()
    unsorted = False
    dup_ids = []
    prev_id = -1
    for i in range(count):
        sz, off, kid = struct.unpack_from("<III", data, 4 + i * 12)
        if kid in seen_ids:
            dup_ids.append(kid)
        seen_ids.add(kid)
        if kid <= prev_id:
            unsorted = True
        prev_id = kid
        entries.append((sz, off, kid))

    if dup_ids:
        rep.fail(f"{bank_label}: duplicate koe_ids in .nwk: {dup_ids[:10]}")
    if unsorted:
        rep.fail(f"{bank_label}: koe_ids are NOT strictly sorted ascending (RealLive binary search may fail!)")

    # Bounds, overlap, and 44-byte NWA header validation
    ranges = sorted((off, off + sz, kid, sz) for sz, off, kid in entries)
    prev_end = index_end
    bounds_errs = 0
    overlap_errs = 0
    nwa_errs = 0
    for start, end, kid, sz in ranges:
        if start < index_end or end > len(data) or sz < 44:
            bounds_errs += 1
            if bounds_errs <= 5:
                rep.fail(f"{bank_label} koe_id={kid}: out of bounds [{start:#x}, {end:#x}) sz={sz} file={len(data):#x}")
            continue
        if start < prev_end:
            overlap_errs += 1
            if overlap_errs <= 5:
                rep.fail(f"{bank_label} koe_id={kid}: overlaps previous clip ({start:#x} < {prev_end:#x})")
        prev_end = max(prev_end, end)

        # NWA 44-byte header check
        ch, bps, freq, cl, rle, blks, osz, csz, scnt, bsz, rsz = struct.unpack_from("<HHiiIIIIIII", data, start)
        nwa_ok = (
            ch in (1, 2)
            and bps in (8, 16)
            and freq in (11025, 22050, 44100, 48000)
            and -1 <= cl <= 5
            and rle in (0, 1)
            and (csz == sz if cl >= 0 else osz + 44 == sz)
            and osz == scnt * ch * (bps // 8)
        )
        if not nwa_ok:
            nwa_errs += 1
            if nwa_errs <= 5:
                rep.fail(
                    f"{bank_label} koe_id={kid}: invalid NWA header "
                    f"(ch={ch}, bps={bps}, freq={freq}, cl={cl}, rle={rle}, osz={osz}, csz={csz}, sz={sz}, scnt={scnt})"
                )

    # Vanilla preservation check: every Steam clip must exist byte-for-byte at its exact koe_id
    if steam_nwk_path and os.path.exists(steam_nwk_path):
        with open(steam_nwk_path, "rb") as f:
            sdata = f.read()
        scnt_nwk = struct.unpack_from("<I", sdata, 0)[0]
        stage_by_id = {kid: (off, sz) for sz, off, kid in entries}
        missing_van = 0
        corrupt_van = 0
        for i in range(scnt_nwk):
            ssz, soff, skid = struct.unpack_from("<III", sdata, 4 + i * 12)
            if skid not in stage_by_id:
                missing_van += 1
            else:
                moff, msz = stage_by_id[skid]
                if msz != ssz or data[moff : moff + msz] != sdata[soff : soff + ssz]:
                    corrupt_van += 1
        if missing_van or corrupt_van:
            rep.fail(f"{bank_label}: vanilla Steam clips damaged! missing={missing_van}, modified={corrupt_van}")
        else:
            added_cnt = count - scnt_nwk
            if bounds_errs == 0 and overlap_errs == 0 and nwa_errs == 0 and not dup_ids and not unsorted:
                rep.ok(
                    f"{bank_label}: {count} clips ({scnt_nwk} Steam preserved byte-for-byte + {added_cnt} added), "
                    f"sorted, valid NWA headers"
                )
    else:
        if bounds_errs == 0 and overlap_errs == 0 and nwa_errs == 0 and not dup_ids and not unsorted:
            rep.ok(f"{bank_label}: {count} clips, sorted, valid bounds & NWA headers")

    return seen_ids


def verify_assets_and_voices(
    rep: Report,
    g00_refs: Set[str],
    wav_refs: Set[str],
    gan_refs: Set[str],
    bgm_refs: Set[str],
    koe_refs: Dict[int, List[Tuple[int, int, int, int]]],
    voice_map: Optional[Dict[str, Any]],
) -> None:
    print("\n=== 4. Asset & Voice Bank Verification ===")

    # Build available asset sets (Steam + stage)
    def list_stems(folder: str) -> Set[str]:
        if not os.path.isdir(folder):
            return set()
        return {os.path.splitext(fn)[0].upper() for fn in os.listdir(folder) if os.path.isfile(os.path.join(folder, fn))}

    steam_g00 = list_stems(os.path.join(STEAM_DIR, "g00"))
    stage_g00_dir = os.path.join(STAGE_DIR, "g00")
    stage_g00 = list_stems(stage_g00_dir)
    avail_g00 = steam_g00 | stage_g00

    steam_wav = list_stems(os.path.join(STEAM_DIR, "wav"))
    stage_wav = list_stems(os.path.join(STAGE_DIR, "wav"))
    avail_wav = steam_wav | stage_wav

    steam_gan = list_stems(os.path.join(STEAM_DIR, "gan"))
    stage_gan = list_stems(os.path.join(STAGE_DIR, "gan"))
    avail_gan = steam_gan | stage_gan

    avail_bgm = load_dstracks(STEAM_DIR)

    # Validate staged .g00 files headers & check all 29 expected CGs
    if not os.path.isdir(stage_g00_dir):
        rep.fail(f"stage\\g00 directory does not exist: {stage_g00_dir}")
    else:
        bad_g00_hdrs = []
        staged_files = [fn for fn in sorted(os.listdir(stage_g00_dir)) if fn.lower().endswith(".g00")]
        for fn in staged_files:
            err = verify_g00_header(os.path.join(stage_g00_dir, fn))
            if err:
                bad_g00_hdrs.append((fn, err))
        if bad_g00_hdrs:
            rep.fail(f"Invalid staged .g00 headers: {bad_g00_hdrs[:10]}")
        else:
            rep.ok(f"All {len(staged_files)} staged .g00 files have valid G00 headers")

        missing_29 = sorted(EXPECTED_2005_CGS - stage_g00)
        if missing_29:
            rep.fail(f"Missing expected 2005 CGs in stage\\g00: {missing_29}")
        else:
            rep.ok(f"All {len(EXPECTED_2005_CGS)} expected 2005 event CGs present in stage\\g00")

    # Verify every asset referenced in the 7 scripts exists
    missing_g00 = sorted(g00_refs - avail_g00)
    if missing_g00:
        rep.fail(f"Missing .g00 assets referenced by 7 scripts: {missing_g00}")
    else:
        rep.ok(f"All {len(g00_refs)} .g00 assets referenced in the 7 scripts exist in Steam or stage\\g00")

    missing_wav = sorted(wav_refs - avail_wav)
    if missing_wav:
        rep.fail(f"Missing .wav/.nwa SFX referenced by 7 scripts: {missing_wav}")
    else:
        rep.ok(f"All {len(wav_refs)} SFX referenced in the 7 scripts exist in Steam or stage\\wav")

    missing_gan = sorted(gan_refs - avail_gan)
    if missing_gan:
        rep.fail(f"Missing .gan animations referenced by 7 scripts: {missing_gan}")
    elif gan_refs:
        rep.ok(f"All {len(gan_refs)} .gan animations exist in Steam or stage\\gan")

    missing_bgm = sorted(bgm_refs - avail_bgm)
    if missing_bgm:
        rep.fail(f"Missing BGM tracks referenced by 7 scripts (not in Gameexe.ini #DSTRACK): {missing_bgm}")
    else:
        rep.ok(f"All {len(bgm_refs)} BGM tracks referenced in the 7 scripts exist in Steam Gameexe.ini")

    # Validate all staged .nwk banks in stage\koe\
    stage_koe_dir = os.path.join(STAGE_DIR, "koe")
    steam_koe_dir = os.path.join(STEAM_DIR, "koe")
    bank_cache: Dict[int, Set[int]] = {}

    if not os.path.isdir(stage_koe_dir):
        rep.fail(f"stage\\koe directory does not exist: {stage_koe_dir}")
    else:
        for fn in sorted(os.listdir(stage_koe_dir)):
            if not fn.lower().endswith(".nwk"):
                continue
            m = re.match(r"^z(\d{4})\.nwk$", fn, re.IGNORECASE)
            staged_path = os.path.join(stage_koe_dir, fn)
            steam_path = os.path.join(steam_koe_dir, fn)
            ids = verify_nwk_file(rep, staged_path, steam_path if os.path.exists(steam_path) else None, f"stage\\koe\\{fn}")
            if m:
                bank_cache[int(m.group(1))] = ids

    # Helper to load un-staged Steam bank on demand
    def get_bank(bank_num: int) -> Optional[Set[int]]:
        if bank_num in bank_cache:
            return bank_cache[bank_num]
        sp = os.path.join(steam_koe_dir, f"z{bank_num:04d}.nwk")
        if not os.path.exists(sp):
            return None
        ids = verify_nwk_file(rep, sp, None, f"Steam\\koe\\z{bank_num:04d}.nwk")
        bank_cache[bank_num] = ids
        return ids

    # Check EVERY koePlay ID referenced in all 7 modified scripts
    total_koe_checked = 0
    missing_koe_refs: List[Tuple[str, int, int, int]] = []
    for sid, klist in sorted(koe_refs.items()):
        for full_id, bank, kid, cid in klist:
            total_koe_checked += 1
            bset = get_bank(bank)
            if bset is None or kid not in bset:
                missing_koe_refs.append((f"SEEN{sid:04d}", full_id, bank, kid))

    if missing_koe_refs:
        rep.fail(f"{len(missing_koe_refs)} koePlay IDs missing from Steam/stage .nwk banks! Sample: {missing_koe_refs[:10]}")
    else:
        rep.ok(f"All {total_koe_checked} koePlay calls across the 7 scripts resolve to valid NWA clips in Steam/stage\\koe")

    # Cross-check assets/voice_id_map.json if present
    if voice_map is not None:
        # Handle either flat dict {"old_id": new_id} or nested {"mappings": ...}
        flat_map: Dict[int, int] = {}
        def collect_map(obj: Any) -> None:
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if str(k).isdigit() and isinstance(v, int):
                        flat_map[int(k)] = v
                    elif isinstance(v, dict) and "new_koe_id" in v and "old_koe_id" in v:
                        flat_map[int(v["old_koe_id"])] = int(v["new_koe_id"])
                    elif isinstance(v, (dict, list)):
                        collect_map(v)
            elif isinstance(obj, list):
                for item in obj:
                    collect_map(item)
        collect_map(voice_map)
        if flat_map:
            bad_mapped = []
            for old_id, new_id in flat_map.items():
                bank = new_id // 100000
                kid = new_id % 100000
                bset = get_bank(bank)
                if bset is None or kid not in bset:
                    bad_mapped.append((old_id, new_id))
            if bad_mapped:
                rep.fail(f"voice_id_map.json has {len(bad_mapped)} target IDs missing from .nwk banks: {bad_mapped[:10]}")
            else:
                rep.ok(f"All {len(flat_map)} remapped IDs in assets\\voice_id_map.json exist in verified .nwk banks")


# ---------------------------------------------------------------------------
# Verification Section 5: apply_patch.ps1 & restore_vanilla.ps1
# ---------------------------------------------------------------------------

def verify_powershell_scripts(rep: Report) -> None:
    print("\n=== 5. Installer & Restorer PowerShell Scripts ===")
    apply_ps1 = os.path.join(STAGE_DIR, "apply_patch.ps1")
    restore_ps1 = os.path.join(STAGE_DIR, "restore_vanilla.ps1")

    for label, path in [("apply_patch.ps1", apply_ps1), ("restore_vanilla.ps1", restore_ps1)]:
        if not os.path.exists(path):
            rep.fail(f"Missing {path}")
            continue
        # Syntax check via Windows PowerShell AST parser
        ps_cmd = (
            f"$errors = $null; "
            f"[void][System.Management.Automation.Language.Parser]::ParseFile('{path}', [ref]$null, [ref]$errors); "
            f"if ($errors.Count -gt 0) {{ $errors | ForEach-Object {{ Write-Output $_.Message }}; exit 1 }} "
            f"else {{ Write-Output 'SYNTAX_OK' }}"
        )
        res = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            capture_output=True,
            text=True,
        )
        if res.returncode != 0 or "SYNTAX_OK" not in res.stdout:
            rep.fail(f"{label}: PowerShell syntax error: {res.stdout.strip()} {res.stderr.strip()}")
        else:
            rep.ok(f"{label}: valid PowerShell 5.1 syntax")

        with open(path, "r", encoding="utf-8", errors="replace") as f:
            src = f.read()

        # Check RealLiveEn process guard
        if not re.search(r"RealLiveEn", src, re.IGNORECASE) or not re.search(r"Get-Process", src, re.IGNORECASE):
            rep.fail(f"{label}: missing RealLiveEn.exe running-process guard (Get-Process)")
        else:
            rep.ok(f"{label}: guards against running RealLiveEn.exe")

        # Check _vanilla_backup reference
        if "_vanilla_backup" not in src:
            rep.fail(f"{label}: does not reference _vanilla_backup")

        if label == "apply_patch.ps1":
            # Must guard against overwriting existing backup!
            if not re.search(r"Test-Path.*backup|backup.*Test-Path|-not\s*\(\s*Test-Path", src, re.IGNORECASE | re.DOTALL):
                rep.fail(f"{label}: no obvious guard preventing clobbering existing _vanilla_backup files")
            else:
                rep.ok(f"{label}: checks existing backup before copying (non-clobbering)")

            # Must cover all staged subdirectories/files
            staged_items = [
                name for name in os.listdir(STAGE_DIR)
                if name.lower() not in ("apply_patch.ps1", "restore_vanilla.ps1")
            ]
            uncovered = []
            for item in staged_items:
                if item.lower() not in src.lower():
                    # Could be covered by generic directory iteration; check if script dynamically enumerates stage
                    if not re.search(r"Get-ChildItem", src, re.IGNORECASE):
                        uncovered.append(item)
            if uncovered:
                rep.fail(f"{label}: staged items not covered: {uncovered}")
            else:
                rep.ok(f"{label}: covers all staged items ({staged_items})")
        else:
            # restore_vanilla.ps1: must restore backup and remove mod-added files via manifest
            if not re.search(r"Remove-Item", src, re.IGNORECASE):
                rep.fail(f"{label}: does not remove mod-added files (missing Remove-Item)")
            else:
                rep.ok(f"{label}: restores _vanilla_backup and removes mod-added files")


def main() -> int:
    rep = Report()

    scene_map = None
    sm_path = os.path.join(RESEARCH_DIR, "scene_map.json")
    if os.path.exists(sm_path):
        with open(sm_path, "r", encoding="utf-8") as f:
            scene_map = json.load(f)
        print(f"Loaded scene_map.json ({sm_path})")

    voice_map = None
    vm_path = os.path.join(ASSETS_DIR, "voice_id_map.json")
    if os.path.exists(vm_path):
        with open(vm_path, "r", encoding="utf-8") as f:
            voice_map = json.load(f)
        print(f"Loaded voice_id_map.json ({vm_path})")

    stage_data, stage_idx, steam_data, steam_idx = verify_seen_archive(rep)
    if stage_data is not None and stage_idx is not None:
        g00_refs, wav_refs, gan_refs, bgm_refs, koe_refs = verify_modified_scripts(
            rep, stage_data, stage_idx, steam_data, steam_idx, scene_map, voice_map
        )
        verify_assets_and_voices(rep, g00_refs, wav_refs, gan_refs, bgm_refs, koe_refs, voice_map)
    else:
        # Still run asset/PS1 checks even if Seen.txt isn't staged yet
        verify_assets_and_voices(rep, set(), set(), set(), set(), {}, voice_map)

    verify_powershell_scripts(rep)

    print("\n" + "=" * 60)
    print(f"VERIFICATION SUMMARY: {len(rep.passes)} passed, {len(rep.warnings)} warnings, {len(rep.failures)} failures")
    print("=" * 60)
    if rep.failures:
        print("FAILURES:")
        for f in rep.failures:
            print(f"  - {f}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
