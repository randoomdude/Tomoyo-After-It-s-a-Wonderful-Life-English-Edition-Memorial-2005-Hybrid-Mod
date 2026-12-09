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
    ini_path = str(paths.vanilla_steam_file("Gameexe.ini", Path(steam_dir)))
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


def _eval_expr_bool(inner: bytes, env: Dict[Any, int]) -> Optional[bool]:
    """Evaluate a RealLive condition expression (possibly without outer parens)."""
    # Strip balanced outer parens if any
    while inner.startswith(b"(") and inner.endswith(b")"):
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

    # First handle top-level logical || (0x3d) and && (0x3c)
    for target_op in (0x3D, 0x3C):
        depth = 0
        for i in range(len(inner) - 1):
            c = inner[i]
            if c in (0x28, 0x5B):
                depth += 1
            elif c in (0x29, 0x5D):
                depth -= 1
            elif c == 0x5C and depth == 0 and inner[i + 1] == target_op:
                lb = _eval_expr_bool(inner[:i], env)
                rb = _eval_expr_bool(inner[i + 2 :], env)
                if target_op == 0x3D:
                    if lb is True or rb is True:
                        return True
                    if lb is False and rb is False:
                        return False
                    return None
                else:
                    if lb is False or rb is False:
                        return False
                    if lb is True and rb is True:
                        return True
                    return None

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


def _eval_simple_cond(cond_raw: bytes, env: Dict[Any, int]) -> Optional[bool]:
    """Evaluate simple condition '(lhs <op> rhs)' or '(var)' against env.
    Returns True/False if statically known under env, else None (unknown -> explore both).
    """
    if not (cond_raw.startswith(b"(") and cond_raw.endswith(b")")):
        return None
    return _eval_expr_bool(cond_raw[1:-1], env)


def _eval_selector_expr(expr_raw: bytes, env: Dict[Any, int]) -> Optional[int]:
    """Evaluate '(expr)' selector for goto_on / goto_case."""
    if not (expr_raw.startswith(b"(") and expr_raw.endswith(b")")):
        return None
    inner = expr_raw[1:-1]
    if inner == b"$\xc8":
        return env.get("store")
    if len(inner) == 6 and inner[0] == 0x24 and inner[1] == 0xFF:
        return struct.unpack_from("<i", inner, 2)[0]
    vr = _parse_var_ref(inner)
    if vr is not None:
        return env.get(vr)
    return None


def _parse_goto_case_targets(args_raw: bytes) -> Optional[Dict[Optional[int], int]]:
    """Parse goto_case '{ (expr)<u32> ... }' into {case_int_or_None: target_offset}."""
    bpos = args_raw.find(b"{")
    if bpos == -1 or not args_raw.endswith(b"}"):
        return None
    p = bpos + 1
    end = len(args_raw) - 1
    mapping: Dict[Optional[int], int] = {}
    while p < end:
        if args_raw[p] != 0x28:
            return None
        close = args_raw.find(b")", p + 1)
        if close == -1 or close + 5 > end:
            return None
        expr = args_raw[p + 1 : close]
        tgt = struct.unpack_from("<I", args_raw, close + 1)[0]
        if expr == b"":
            mapping[None] = tgt
        elif len(expr) == 6 and expr[0] == 0x24 and expr[1] == 0xFF:
            mapping[struct.unpack_from("<i", expr, 2)[0]] = tgt
        else:
            return None
        p = close + 5
    return mapping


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
    edges: Dict[int, Set[int]] = defaultdict(set)
    texts: List[str] = []
    cgs: List[str] = []
    koe_ids: List[Tuple[int, int, int, int]] = []
    koe_events: List[Tuple[int, Tuple[int, int, int, int]]] = []
    text_events: List[Tuple[int, str]] = []
    seen_text_idx: Set[int] = set()
    seen_cg_idx: Set[int] = set()
    seen_koe_idx: Set[int] = set()
    reached_end = False
    stopped_at: Set[int] = set()
    steps = 0

    def push(src_idx: int, dst_idx: int, next_env: Dict[Any, int]) -> None:
        edges[src_idx].add(dst_idx)
        work.append((dst_idx, next_env))

    while work and steps < max_steps:
        idx, env = work.pop()
        if idx < 0 or idx >= len(instrs):
            reached_end = True
            continue
        ins = instrs[idx]
        if ins.offset in stop_offsets:
            stopped_at.add(ins.offset)
            continue

        # Keep env small: only track 'store' and choice-derived vars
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
                text_events.append((idx, ins.text))
            push(idx, idx + 1, env)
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
            push(idx, idx + 1, new_env)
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
                    koe_events.append((idx, kc))

            # Control flow
            if ins.op_type == 0 and ins.op_mod == 1:
                if ins.op_code == 0:  # goto
                    tgt_i = off_to_idx.get(ins.jump_targets[0])
                    if tgt_i is not None:
                        push(idx, tgt_i, env)
                    continue
                elif ins.op_code in (1, 2):  # goto_if (1), goto_unless (2)
                    cond_raw = ins.args_raw[:-4]
                    res = _eval_simple_cond(cond_raw, env)
                    tgt_i = off_to_idx.get(ins.jump_targets[0])
                    if res is None:
                        # Unknown flag -> explore both
                        push(idx, idx + 1, env)
                        if tgt_i is not None:
                            push(idx, tgt_i, env)
                    else:
                        take_jump = res if ins.op_code == 1 else (not res)
                        if take_jump:
                            if tgt_i is not None:
                                push(idx, tgt_i, env)
                        else:
                            push(idx, idx + 1, env)
                    continue
                elif ins.op_code == 3:  # goto_on(expr) { t0, t1, ... }
                    brace_pos = ins.args_raw.find(b"{")
                    expr_raw = ins.args_raw[:brace_pos] if brace_pos != -1 else b""
                    val = _eval_selector_expr(expr_raw, env)
                    if val is not None and 0 <= val < len(ins.jump_targets):
                        tgt_i = off_to_idx.get(ins.jump_targets[val])
                        if tgt_i is not None:
                            push(idx, tgt_i, env)
                    else:
                        for t in ins.jump_targets:
                            tgt_i = off_to_idx.get(t)
                            if tgt_i is not None:
                                push(idx, tgt_i, env)
                    continue
                elif ins.op_code == 4:  # goto_case(expr) { (k) t, ... }
                    brace_pos = ins.args_raw.find(b"{")
                    expr_raw = ins.args_raw[:brace_pos] if brace_pos != -1 else b""
                    val = _eval_selector_expr(expr_raw, env)
                    case_map = _parse_goto_case_targets(ins.args_raw)
                    if val is not None and case_map is not None:
                        tgt_off = case_map.get(val, case_map.get(None))
                        if tgt_off is not None:
                            tgt_i = off_to_idx.get(tgt_off)
                            if tgt_i is not None:
                                push(idx, tgt_i, env)
                        else:
                            push(idx, idx + 1, env)
                    else:
                        for t in ins.jump_targets:
                            tgt_i = off_to_idx.get(t)
                            if tgt_i is not None:
                                push(idx, tgt_i, env)
                    continue
                elif ins.op_code in (5, 6, 7, 8, 9, 16):  # gosub variants: continue after call too
                    push(idx, idx + 1, env)
                    continue
                elif ins.op_code in (10, 11, 13, 17, 19):  # ret / jump / rtl
                    reached_end = True
                    continue

            # If a nested select is hit, clear 'store' and continue
            if ins.op_type == 0 and ins.op_mod == 2:
                new_env = dict(env)
                new_env.pop("store", None)
                push(idx, idx + 1, new_env)
                continue

            # Functions like strcmp overwrite store
            if ins.op_type == 1 and ins.op_mod == 10 and ins.op_code == 4:
                new_env = dict(env)
                new_env.pop("store", None)
                push(idx, idx + 1, new_env)
                continue

        push(idx, idx + 1, env)

    return {
        "visited_indices": visited_indices,
        "edges": edges,
        "texts": texts,
        "cgs": cgs,
        "koe_ids": koe_ids,
        "koe_events": koe_events,
        "text_events": text_events,
        "reached_end": reached_end,
        "stopped_at": stopped_at,
        "steps": steps,
    }


def compute_branch_rejoin_detailed(
    instrs: List[rl_parser.Instruction],
    off_to_idx: Dict[int, int],
    select_idx: int,
    argc: int,
) -> Tuple[Optional[int], Set[int], List[Dict[str, Any]]]:
    """Find final common post-divergence region & primary rejoin offset (handles mid-scene shared bridges & multi-exit rejoins)."""
    full_traces = [
        trace_choice_option(instrs, off_to_idx, select_idx, c)
        for c in range(argc)
    ]
    common = set(full_traces[0]["visited_indices"])
    for tr in full_traces[1:]:
        common &= tr["visited_indices"]

    all_visited = set().union(*(tr["visited_indices"] for tr in full_traces))
    unique_indices = all_visited - common
    if not unique_indices:
        return None, set(), full_traces

    # Build reverse CFG from union of all traced edges to find all nodes that can still reach any branch-specific node
    rev_edges: Dict[int, Set[int]] = defaultdict(set)
    for tr in full_traces:
        for u, vs in tr["edges"].items():
            for v in vs:
                rev_edges[v].add(u)

    can_reach_unique: Set[int] = set(unique_indices)
    stack = list(unique_indices)
    while stack:
        cur = stack.pop()
        for prev in rev_edges.get(cur, ()):
            if prev not in can_reach_unique:
                can_reach_unique.add(prev)
                stack.append(prev)

    # Nodes visited by ALL choices from which NO branch-specific node is ever reachable again
    post_div_common = common - can_reach_unique
    if not post_div_common:
        return None, set(), full_traces

    post_div_offs = {instrs[i].offset for i in post_div_common}

    # BFS forward along Choice 0's CFG from select_idx + 1 to find the first entry into post_div_common
    rejoin_off: Optional[int] = None
    q: List[int] = [select_idx + 1]
    seen_bfs: Set[int] = {select_idx + 1}
    edges0 = full_traces[0]["edges"]
    head = 0
    while head < len(q):
        cur = q[head]
        head += 1
        if cur in post_div_common:
            rejoin_off = instrs[cur].offset
            break
        for nxt in sorted(edges0.get(cur, ())):
            if nxt not in seen_bfs:
                seen_bfs.add(nxt)
                q.append(nxt)

    if rejoin_off is not None:
        bounded_traces = [
            trace_choice_option(instrs, off_to_idx, select_idx, c, stop_offsets=post_div_offs)
            for c in range(argc)
        ]
        return rejoin_off, post_div_offs, bounded_traces
    return None, set(), full_traces


def compute_branch_rejoin(
    instrs: List[rl_parser.Instruction],
    off_to_idx: Dict[int, int],
    select_idx: int,
    argc: int,
) -> Tuple[Optional[int], List[Dict[str, Any]]]:
    """Compatibility wrapper returning (rejoin_off, bounded_traces)."""
    rejoin_off, _, bounded_traces = compute_branch_rejoin_detailed(instrs, off_to_idx, select_idx, argc)
    return rejoin_off, bounded_traces


def trace_from_start_with_fixed_select(
    instrs: List[rl_parser.Instruction],
    off_to_idx: Dict[int, int],
    start_idx: int,
    fixed_select_idx: int,
    choice_val: int,
    stop_offsets: Optional[Set[int]] = None,
    max_steps: int = 20000,
) -> Dict[str, Any]:
    """Trace all reachable instructions from start_idx when fixed_select_idx returns choice_val."""
    stop_offsets = stop_offsets or set()
    visited: Set[Tuple[int, Tuple[Tuple[Any, int], ...]]] = set()
    work: List[Tuple[int, Dict[Any, int]]] = [(start_idx, {})]
    visited_indices: Set[int] = set()
    texts: List[str] = []
    cgs: List[str] = []
    koe_ids: List[Tuple[int, int, int, int]] = []
    seen_text_idx: Set[int] = set()
    seen_cg_idx: Set[int] = set()
    seen_koe_idx: Set[int] = set()
    steps = 0

    while work and steps < max_steps:
        idx, env = work.pop()
        if idx < 0 or idx >= len(instrs):
            continue
        ins = instrs[idx]
        if ins.offset in stop_offsets:
            continue
        state_key = (idx, tuple(sorted((str(k), v) for k, v in env.items())))
        if state_key in visited:
            continue
        visited.add(state_key)
        visited_indices.add(idx)
        steps += 1

        if ins.kind == "halt":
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
                if op == 0x1E:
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
            if idx == fixed_select_idx and ins.op_type == 0 and ins.op_mod == 2:
                new_env = dict(env)
                new_env["store"] = choice_val
                work.append((idx + 1, new_env))
                continue
            if ins.op_type == 0 and ins.op_mod == 2:
                new_env = dict(env)
                new_env.pop("store", None)
                work.append((idx + 1, new_env))
                continue
            if ins.op_type == 1 and ins.op_mod == 10 and ins.op_code == 4:
                new_env = dict(env)
                new_env.pop("store", None)
                work.append((idx + 1, new_env))
                continue
            if ins.op_type == 0 and ins.op_mod == 1:
                if ins.op_code == 0:
                    tgt_i = off_to_idx.get(ins.jump_targets[0])
                    if tgt_i is not None:
                        work.append((tgt_i, env))
                    continue
                elif ins.op_code in (1, 2):
                    res = _eval_simple_cond(ins.args_raw[:-4], env)
                    tgt_i = off_to_idx.get(ins.jump_targets[0])
                    if res is None:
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
                elif ins.op_code == 3:
                    brace_pos = ins.args_raw.find(b"{")
                    expr_raw = ins.args_raw[:brace_pos] if brace_pos != -1 else b""
                    val = _eval_selector_expr(expr_raw, env)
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
                elif ins.op_code == 4:
                    brace_pos = ins.args_raw.find(b"{")
                    expr_raw = ins.args_raw[:brace_pos] if brace_pos != -1 else b""
                    val = _eval_selector_expr(expr_raw, env)
                    case_map = _parse_goto_case_targets(ins.args_raw)
                    if val is not None and case_map is not None:
                        tgt_off = case_map.get(val, case_map.get(None))
                        if tgt_off is not None:
                            tgt_i = off_to_idx.get(tgt_off)
                            if tgt_i is not None:
                                work.append((tgt_i, env))
                        else:
                            work.append((idx + 1, env))
                    else:
                        for t in ins.jump_targets:
                            tgt_i = off_to_idx.get(t)
                            if tgt_i is not None:
                                work.append((tgt_i, env))
                    continue
                elif ins.op_code in (5, 6, 7, 8, 9, 16):
                    work.append((idx + 1, env))
                    continue
                elif ins.op_code in (10, 11, 13, 17, 19):
                    continue
        work.append((idx + 1, env))

    return {
        "visited_indices": visited_indices,
        "texts": texts,
        "cgs": cgs,
        "koe_ids": koe_ids,
        "steps": steps,
    }


def enumerate_branch_paths(
    instrs: List[rl_parser.Instruction],
    off_to_idx: Dict[int, int],
    select_idx: int,
    choice_val: int,
    stop_offsets: Set[int],
    max_paths: int = 64,
    max_steps_per_path: int = 6000,
) -> List[Dict[str, Any]]:
    """Enumerate concrete execution paths for choice_val from select_idx+1 until hitting stop_offsets or end."""
    results: List[Dict[str, Any]] = []

    def run_path(
        start_i: int,
        env: Dict[Any, int],
        visited_on_path: Set[int],
        events: List[Tuple[str, int, Any]],
        steps: int,
    ) -> None:
        if len(results) >= max_paths:
            return
        idx = start_i
        cur_env = dict(env)
        cur_visited = set(visited_on_path)
        cur_events = list(events)

        while steps < max_steps_per_path:
            if idx < 0 or idx >= len(instrs):
                results.append({"events": cur_events, "stop_offset": None})
                return
            ins = instrs[idx]
            if ins.offset in stop_offsets:
                results.append({"events": cur_events, "stop_offset": ins.offset})
                return
            if idx in cur_visited:
                # Loop back-edge on same path -> terminate path cleanly
                results.append({"events": cur_events, "stop_offset": None})
                return
            cur_visited.add(idx)
            steps += 1

            if ins.kind == "halt":
                results.append({"events": cur_events, "stop_offset": None})
                return
            if ins.kind == "text":
                cur_events.append(("text", idx, ins.text))
                idx += 1
                continue
            if ins.kind == "assign":
                parsed = _parse_assign_simple(ins.raw)
                if parsed is not None:
                    lhs, op, rhs = parsed
                    if op == 0x1E:
                        if rhs is None:
                            cur_env.pop(lhs, None)
                        elif rhs[0] == "const":
                            cur_env[lhs] = rhs[1]
                        elif rhs[0] == "ref":
                            if rhs[1] in cur_env:
                                cur_env[lhs] = cur_env[rhs[1]]
                            else:
                                cur_env.pop(lhs, None)
                    else:
                        cur_env.pop(lhs, None)
                idx += 1
                continue
            if ins.kind == "func":
                sc = extract_strcpy(ins)
                if sc is not None and sc[0] in (1000, 1001, 1002, 1003, 1004) and sc[1].upper() != "NONE":
                    cur_events.append(("cg", idx, sc[1].upper()))
                kc = extract_koe_call(ins)
                if kc is not None:
                    cur_events.append(("koe", idx, kc))
                if ins.op_type == 0 and ins.op_mod == 2:
                    cur_env.pop("store", None)
                    idx += 1
                    continue
                if ins.op_type == 1 and ins.op_mod == 10 and ins.op_code == 4:
                    cur_env.pop("store", None)
                    idx += 1
                    continue
                if ins.op_type == 0 and ins.op_mod == 1:
                    if ins.op_code == 0:
                        tgt_i = off_to_idx.get(ins.jump_targets[0])
                        if tgt_i is None:
                            results.append({"events": cur_events, "stop_offset": None})
                            return
                        idx = tgt_i
                        continue
                    elif ins.op_code in (1, 2):
                        res = _eval_simple_cond(ins.args_raw[:-4], cur_env)
                        tgt_i = off_to_idx.get(ins.jump_targets[0])
                        if res is None:
                            run_path(idx + 1, cur_env, cur_visited, cur_events, steps)
                            if tgt_i is not None:
                                run_path(tgt_i, cur_env, cur_visited, cur_events, steps)
                            return
                        take_jump = res if ins.op_code == 1 else (not res)
                        if take_jump:
                            if tgt_i is None:
                                results.append({"events": cur_events, "stop_offset": None})
                                return
                            idx = tgt_i
                        else:
                            idx += 1
                        continue
                    elif ins.op_code == 3:
                        brace_pos = ins.args_raw.find(b"{")
                        expr_raw = ins.args_raw[:brace_pos] if brace_pos != -1 else b""
                        val = _eval_selector_expr(expr_raw, cur_env)
                        if val is not None and 0 <= val < len(ins.jump_targets):
                            tgt_i = off_to_idx.get(ins.jump_targets[val])
                            if tgt_i is None:
                                results.append({"events": cur_events, "stop_offset": None})
                                return
                            idx = tgt_i
                            continue
                        for t in ins.jump_targets:
                            tgt_i = off_to_idx.get(t)
                            if tgt_i is not None:
                                run_path(tgt_i, cur_env, cur_visited, cur_events, steps)
                        return
                    elif ins.op_code == 4:
                        brace_pos = ins.args_raw.find(b"{")
                        expr_raw = ins.args_raw[:brace_pos] if brace_pos != -1 else b""
                        val = _eval_selector_expr(expr_raw, cur_env)
                        case_map = _parse_goto_case_targets(ins.args_raw)
                        if val is not None and case_map is not None:
                            tgt_off = case_map.get(val, case_map.get(None))
                            if tgt_off is not None:
                                tgt_i = off_to_idx.get(tgt_off)
                                if tgt_i is None:
                                    results.append({"events": cur_events, "stop_offset": None})
                                    return
                                idx = tgt_i
                            else:
                                idx += 1
                            continue
                        for t in ins.jump_targets:
                            tgt_i = off_to_idx.get(t)
                            if tgt_i is not None:
                                run_path(tgt_i, cur_env, cur_visited, cur_events, steps)
                        return
                    elif ins.op_code in (5, 6, 7, 8, 9, 16):
                        idx += 1
                        continue
                    elif ins.op_code in (10, 11, 13, 17, 19):
                        results.append({"events": cur_events, "stop_offset": None})
                        return
            idx += 1

        results.append({"events": cur_events, "stop_offset": None})

    run_path(select_idx + 1, {"store": choice_val}, set(), [], 0)
    return results


def _flatten_voice_map(voice_map: Optional[Dict[str, Any]]) -> Tuple[Dict[int, int], Dict[int, int]]:
    """Return (old_to_new, new_to_old) integer dicts from voice_id_map.json."""
    old_to_new: Dict[int, int] = {}
    if voice_map is None:
        return old_to_new, {}

    def collect(obj: Any) -> None:
        if isinstance(obj, dict):
            for k, v in obj.items():
                if str(k).isdigit() and isinstance(v, int):
                    old_to_new[int(k)] = v
                elif isinstance(v, dict) and "new_koe_id" in v and "old_koe_id" in v:
                    old_to_new[int(v["old_koe_id"])] = int(v["new_koe_id"])
                elif isinstance(v, (dict, list)):
                    collect(v)
        elif isinstance(obj, list):
            for item in obj:
                collect(item)

    collect(voice_map)
    new_to_old = {v: k for k, v in old_to_new.items()}
    return old_to_new, new_to_old


def _strip_context_text(line: str) -> str:
    """Extract normalized dialogue/narration body from alignment context strings."""
    s = line.strip()
    m = re.match(r"^[A-Za-z0-9_ ?]+:\s*(.+)$", s)
    if m:
        s = m.group(1).strip()
    s = s.strip('"').strip()
    return normalize_text(s)


def _strip_script_text_body(raw_text: str) -> str:
    """Strip Steam speaker header 【\"Name\"】 and outer quotes from script text instruction."""
    s = raw_text.strip()
    s = re.sub(r"^【[^】]*】", "", s).strip()
    s = s.strip('"').replace('\\"', '"').strip('"').strip()
    return normalize_text(s)


# ---------------------------------------------------------------------------
# Verification Section 1: Seen.txt Archive Index Integrity
# ---------------------------------------------------------------------------

def verify_seen_archive(rep: Report) -> Tuple[Optional[bytes], Optional[Dict[int, Tuple[int, int]]], bytes, Dict[int, Tuple[int, int]]]:
    print("\n=== 1. Seen.txt Archive Integrity ===")
    steam_seen_path = str(paths.vanilla_steam_file("Seen.txt"))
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

    # Decompress & parse every single scenario to exact EOF & check unmodified scenarios match vanilla Steam
    decomp_errs = 0
    eof_errs = 0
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
        try:
            s_parsed = rl_parser.parse_bytecode(bc)
            if not s_parsed or s_parsed[-1].end_offset != len(bc):
                eof_errs += 1
                if eof_errs <= 10:
                    rep.fail(f"SEEN{sid:04d} bytecode did not parse to exact EOF")
        except Exception as e:
            eof_errs += 1
            if eof_errs <= 10:
                rep.fail(f"SEEN{sid:04d} bytecode parse error: {e}")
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
    if decomp_errs == 0 and eof_errs == 0:
        rep.ok(f"All {len(stage_ids)} scenarios decompress cleanly with valid v10002 headers and parse to exact EOF")
    elif decomp_errs == 0:
        rep.fail(f"{eof_errs} scenarios failed exact-EOF bytecode parse")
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
    v2_alignment: Optional[Dict[str, Any]] = None,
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
                rejoin_off, post_div_offs, branch_traces = compute_branch_rejoin_detailed(
                    instrs, off_to_idx, sel_idx, sel_ins.argc
                )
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
                        f"new_koe={len(b_new_koe)}, 2005_cgs={b_cgs}, stopped={[hex(x) for x in sorted(tr['stopped_at'])]}"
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
                        # Combined: must reach BOTH Memorial/bridge (incl. Tomoya) AND 2005 content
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

                # ---------------------------------------------------------------
                # v2 Alignment Verification: Deduplication, Bridges & Tomoya Voice
                # ---------------------------------------------------------------
                align = (
                    v2_alignment.get("scripts", {}).get(sname)
                    if isinstance(v2_alignment, dict)
                    else None
                )
                if align is not None and rejoin_off is not None:
                    old_to_new, new_to_old = _flatten_voice_map(voice_map)
                    ep0_idx = off_to_idx.get(hdr.entrypoints[0], 0)

                    # 1. Choice count / non-redundancy
                    rec_choices = align.get("recommended_choices", [])
                    if rec_choices and sel_ins.argc != len(rec_choices):
                        rep.fail(
                            f"{sname} v2: expected {len(rec_choices)} choice(s) per v2_alignment.json "
                            f"({rec_choices}), found {sel_ins.argc} ({sel_ins.select_choices})"
                        )
                    else:
                        rep.ok(f"{sname} v2: non-redundant choice count matches alignment ({sel_ins.argc} options)")

                    # 2. Choice 0 full-scenario 100% vanilla Steam preservation (apples-to-apples from entrypoint[0])
                    s_off_to_idx = {ins.offset: i for i, ins in enumerate(s_instrs)}
                    s_ep0_idx = s_off_to_idx.get(s_hdr.entrypoints[0], 0)
                    s_tr_full = trace_from_start_with_fixed_select(s_instrs, s_off_to_idx, s_ep0_idx, -1, 0)
                    s_reach_texts = Counter(normalize_text(t) for t in s_tr_full["texts"])
                    s_reach_koes = Counter(k[0] for k in s_tr_full["koe_ids"])
                    s_reach_tomoya = Counter(k[0] for k in s_tr_full["koe_ids"] if k[3] == 5)

                    tr0_full = trace_from_start_with_fixed_select(instrs, off_to_idx, ep0_idx, sel_idx, 0)
                    tr0_texts = Counter(normalize_text(t) for t in tr0_full["texts"])
                    tr0_koes = Counter(k[0] for k in tr0_full["koe_ids"])
                    tr0_tomoya = Counter(k[0] for k in tr0_full["koe_ids"] if k[3] == 5)
                    tr0_miss_txt = s_reach_texts - tr0_texts
                    tr0_miss_koe = s_reach_koes - tr0_koes
                    tr0_miss_tom = s_reach_tomoya - tr0_tomoya
                    tr0_leaked_cg = sorted(set(tr0_full["cgs"]) & EXPECTED_2005_CGS)
                    tr0_leaked_koe = sorted({k[0] for k in tr0_full["koe_ids"] if k[0] not in steam_koe_id_set})
                    if tr0_miss_txt or tr0_miss_koe or tr0_miss_tom or tr0_leaked_cg or tr0_leaked_koe:
                        rep.fail(
                            f"{sname} v2 Choice 0 full-canon check failed! "
                            f"miss_txt={sum(tr0_miss_txt.values())}, miss_koe={sum(tr0_miss_koe.values())}, "
                            f"miss_tomoya={sum(tr0_miss_tom.values())}, leaked_cgs={tr0_leaked_cg}, "
                            f"leaked_koe={len(tr0_leaked_koe)}"
                        )
                    else:
                        rep.ok(
                            f"{sname} v2: Choice 0 preserves 100% vanilla Steam canon "
                            f"({sum(s_reach_texts.values())} lines, {sum(s_reach_koes.values())} koes, {sum(s_reach_tomoya.values())} Tomoya)"
                        )

                    # 3. Shared lead-in & shared ending Tomoya/heroine voice preservation
                    s_div = int(align["steam_diverge_offset"])
                    s_rej = int(align["steam_rejoin_offset"])
                    van_leadin_koes = [
                        kc for ins in s_instrs if ins.offset < s_div
                        for kc in [extract_koe_call(ins)] if kc is not None
                    ]
                    van_interior_koes = [
                        kc for ins in s_instrs if s_div <= ins.offset < s_rej
                        for kc in [extract_koe_call(ins)] if kc is not None
                    ]
                    van_ending_koes = [
                        kc for ins in s_instrs if ins.offset >= s_rej
                        for kc in [extract_koe_call(ins)] if kc is not None
                    ]
                    van_leadin_cnt = Counter(k[0] for k in van_leadin_koes)
                    van_interior_cnt = Counter(k[0] for k in van_interior_koes)
                    van_ending_cnt = Counter(k[0] for k in van_ending_koes)
                    van_leadin_tom = Counter(k[0] for k in van_leadin_koes if k[3] == 5)
                    van_ending_tom = Counter(k[0] for k in van_ending_koes if k[3] == 5)

                    # Pre-select staged koes (instructions strictly before sel_ins.offset)
                    pre_sel_koes = [
                        kc for ins in instrs if ins.offset < sel_ins.offset
                        for kc in [extract_koe_call(ins)] if kc is not None
                    ]
                    pre_sel_cnt = Counter(k[0] for k in pre_sel_koes)
                    pre_sel_tom = Counter(k[0] for k in pre_sel_koes if k[3] == 5)
                    miss_leadin_koe = van_leadin_cnt - pre_sel_cnt
                    miss_leadin_tom = van_leadin_tom - pre_sel_tom

                    post_rej_starts = sorted(branch_traces[0]["stopped_at"]) or [rejoin_off]
                    post_rej_cnt: Counter = Counter()
                    post_rej_tom: Counter = Counter()
                    seen_post_idx: Set[int] = set()
                    for st_off in post_rej_starts:
                        if st_off in off_to_idx:
                            pr_tr = trace_from_start_with_fixed_select(instrs, off_to_idx, off_to_idx[st_off], -1, 0)
                            for v_i in pr_tr["visited_indices"]:
                                if v_i not in seen_post_idx:
                                    seen_post_idx.add(v_i)
                                    kc_p = extract_koe_call(instrs[v_i])
                                    if kc_p is not None:
                                        post_rej_cnt[kc_p[0]] += 1
                                        if kc_p[3] == 5:
                                            post_rej_tom[kc_p[0]] += 1
                    miss_ending_koe = van_ending_cnt - post_rej_cnt
                    miss_ending_tom = van_ending_tom - post_rej_tom

                    if miss_leadin_koe or miss_leadin_tom:
                        rep.fail(
                            f"{sname} v2: shared lead-in missing Steam voices before choice! "
                            f"miss_koe={list(miss_leadin_koe.items())[:5]}, miss_tom={list(miss_leadin_tom.items())[:5]}"
                        )
                    else:
                        rep.ok(
                            f"{sname} v2: shared lead-in plays before choice "
                            f"({len(van_leadin_koes)} Steam koes, {sum(van_leadin_tom.values())} Tomoya)"
                        )

                    if miss_ending_koe or miss_ending_tom:
                        rep.fail(
                            f"{sname} v2: shared ending missing Steam voices after rejoin{[hex(x) for x in post_rej_starts]}! "
                            f"miss_koe={list(miss_ending_koe.items())[:5]}, miss_tom={list(miss_ending_tom.items())[:5]}"
                        )
                    else:
                        rep.ok(
                            f"{sname} v2: shared ending plays after rejoin{[hex(x) for x in post_rej_starts]} "
                            f"({len(van_ending_koes)} Steam koes, {sum(van_ending_tom.values())} Tomoya)"
                        )

                    # 4. Path-sensitive deduplication check for Choice 1 (Combined) and Choice 2 (if present)
                    tail_koe_cache: Dict[int, Counter] = {}
                    for stop_o in post_div_offs:
                        if stop_o in off_to_idx:
                            t_tr = trace_from_start_with_fixed_select(instrs, off_to_idx, off_to_idx[stop_o], -1, 0)
                            tail_koe_cache[stop_o] = Counter(k[0] for k in t_tr["koe_ids"])

                    old_pre_bodies = {
                        _strip_context_text(x) for x in align.get("old_pre_context", [])
                        if len(_strip_context_text(x)) >= 8
                    }
                    old_post_bodies = {
                        _strip_context_text(x) for x in align.get("old_post_context", [])
                        if len(_strip_context_text(x)) >= 8
                    }

                    paths_opt1 = enumerate_branch_paths(instrs, off_to_idx, sel_idx, 1, post_div_offs)
                    dedup_errs: List[str] = []
                    check_opts = [(1, paths_opt1)]
                    if sel_ins.argc > 2:
                        check_opts.append((2, enumerate_branch_paths(instrs, off_to_idx, sel_idx, 2, post_div_offs)))

                    for opt_num, opt_paths in check_opts:
                        if not opt_paths:
                            dedup_errs.append(f"Opt {opt_num}: 0 paths enumerated")
                        for p_i, pdata in enumerate(opt_paths):
                            evs = pdata["events"]
                            stop_o = pdata["stop_offset"]
                            koe_evs = [(idx_e, kc) for kind, idx_e, kc in evs if kind == "koe"]
                            canon_cnt = Counter(new_to_old.get(kc[0], kc[0]) for _, kc in koe_evs)

                            # (a) Lead-in duplication
                            lead_dups = sorted(
                                cid for cid in canon_cnt
                                if van_leadin_cnt[cid] > 0 and van_interior_cnt[cid] == 0
                            )
                            if lead_dups:
                                dedup_errs.append(f"Opt {opt_num} path#{p_i}: replayed shared lead-in koe_ids={lead_dups[:5]}")

                            # (b) Ending duplication (path-sensitive using actual stop_o!)
                            if stop_o is not None and stop_o in tail_koe_cache:
                                tail_cnt = tail_koe_cache[stop_o]
                                end_dups = sorted(
                                    cid for cid in canon_cnt
                                    if tail_cnt[cid] > 0 and van_interior_cnt[cid] == 0
                                )
                                if end_dups:
                                    dedup_errs.append(
                                        f"Opt {opt_num} path#{p_i} (stop={stop_o:#x}): replayed shared ending koe_ids={end_dups[:5]}"
                                    )

                            # (c) Intra-branch shared koe duplication
                            if opt_num == 1:
                                intra_dups = sorted(
                                    (cid, cnt) for cid, cnt in canon_cnt.items()
                                    if cid in steam_koe_id_set and cnt > max(1, van_interior_cnt[cid])
                                )
                                if intra_dups:
                                    dedup_errs.append(f"Opt 1 path#{p_i}: duplicated shared koe_ids={intra_dups[:5]}")

                            # (d) Unvoiced replay of 2005 pre/post context texts
                            non_steam_bodies = {
                                _strip_script_text_body(txt)
                                for kind, _, txt in evs
                                if kind == "text" and normalize_text(txt) not in steam_texts
                            }
                            pre_txt_dups = sorted(non_steam_bodies & old_pre_bodies)
                            if pre_txt_dups:
                                dedup_errs.append(f"Opt {opt_num} path#{p_i}: replayed 2005 lead-in text={pre_txt_dups[:3]}")
                            if stop_o == rejoin_off:
                                post_txt_dups = sorted(non_steam_bodies & old_post_bodies)
                                if post_txt_dups:
                                    dedup_errs.append(f"Opt {opt_num} path#{p_i}: replayed 2005 ending text={post_txt_dups[:3]}")

                    if dedup_errs:
                        for de in dedup_errs[:8]:
                            rep.fail(f"{sname} v2 dedup: {de}")
                    else:
                        rep.ok(
                            f"{sname} v2: ZERO duplicated shared koe_ids or unvoiced lead-in/ending replays "
                            f"across {sum(len(ps) for _, ps in check_opts)} concrete path(s)"
                        )

                    # 5. Mid-scene bridge verification (e.g., SEEN0814 chronological HCG11 -> Steam bridge -> HCG10)
                    v2005_off, v2005_len = v2005_idx[sid]
                    _, v2005_bc = rl_parser.parse_seen_blob(
                        v2005_data[v2005_off : v2005_off + v2005_len], strict_lzss_eof=False, strict_header=False
                    )
                    v2005_instrs = rl_parser.parse_bytecode(v2005_bc)

                    bridges = align.get("mid_scene_bridges", [])
                    for br in bridges:
                        br_id = br.get("id", "bridge")
                        br_steam_koes = [int(x) for x in br.get("steam_koe_ids", [])]
                        br_old_koes = {int(x) for x in br.get("old_koe_ids", [])}
                        br_old_remapped = {old_to_new[k] for k in br_old_koes if k in old_to_new}
                        opt1_koe_set = {k[0] for k in branch_traces[1]["koe_ids"]}
                        miss_br_koes = [k for k in br_steam_koes if k not in opt1_koe_set]
                        leaked_br_old = sorted(br_old_remapped & opt1_koe_set)

                        if miss_br_koes or leaked_br_old:
                            rep.fail(
                                f"{sname} v2 bridge '{br_id}': missing Steam bridge koes={miss_br_koes[:5]}, "
                                f"leaked remapped 2005 bridge koes={leaked_br_old[:5]}"
                            )
                        else:
                            br_tom_cnt = sum(1 for k in br_steam_koes if steam_tomoya[k] > 0)
                            rep.ok(
                                f"{sname} v2 bridge '{br_id}': all {len(br_steam_koes)} Steam voiced bridge koes "
                                f"(incl. {br_tom_cnt} Tomoya) played in Choice 1, 0 remapped 2005 bridge koes"
                            )

                        # Chronological order check: pre-bridge 2005 CGs < bridge Steam koes < post-bridge 2005 CGs
                        o_div = int(align["old_diverge_offset"])
                        o_rej = int(align["old_rejoin_offset"])
                        br_o_s = int(br["old_start_offset"])
                        br_o_e = int(br["old_end_offset"])
                        pre_cgs = {
                            extract_strcpy(ins)[1].upper()
                            for ins in v2005_instrs
                            if o_div <= ins.offset < br_o_s
                            and extract_strcpy(ins) is not None
                            and extract_strcpy(ins)[0] == 1000
                            and extract_strcpy(ins)[1].upper() in EXPECTED_2005_CGS
                        }
                        post_cgs = {
                            extract_strcpy(ins)[1].upper()
                            for ins in v2005_instrs
                            if br_o_e <= ins.offset < o_rej
                            and extract_strcpy(ins) is not None
                            and extract_strcpy(ins)[0] == 1000
                            and extract_strcpy(ins)[1].upper() in EXPECTED_2005_CGS
                        }
                        br_steam_set = set(br_steam_koes)
                        order_errs = []
                        for p_i, pdata in enumerate(paths_opt1):
                            evs = pdata["events"]
                            pre_pos = [ei for ei, (kd, _, val) in enumerate(evs) if kd == "cg" and val in pre_cgs]
                            br_pos = [ei for ei, (kd, _, val) in enumerate(evs) if kd == "koe" and val[0] in br_steam_set]
                            post_pos = [ei for ei, (kd, _, val) in enumerate(evs) if kd == "cg" and val in post_cgs]
                            if pre_cgs and not pre_pos:
                                order_errs.append(f"path#{p_i}: missing pre-bridge CGs {sorted(pre_cgs)}")
                            if not br_pos:
                                order_errs.append(f"path#{p_i}: missing bridge koes")
                            if post_cgs and not post_pos:
                                order_errs.append(f"path#{p_i}: missing post-bridge CGs {sorted(post_cgs)}")
                            if pre_pos and br_pos and max(pre_pos) >= min(br_pos):
                                order_errs.append(f"path#{p_i}: pre-bridge CG after bridge start ({max(pre_pos)} >= {min(br_pos)})")
                            if br_pos and post_pos and max(br_pos) >= min(post_pos):
                                order_errs.append(f"path#{p_i}: bridge end after post-bridge CG ({max(br_pos)} >= {min(post_pos)})")
                        if order_errs:
                            rep.fail(f"{sname} v2 bridge '{br_id}' chronological order failed: {order_errs[:4]}")
                        else:
                            rep.ok(
                                f"{sname} v2 bridge '{br_id}': chronological order verified "
                                f"({sorted(pre_cgs)} -> voiced Steam bridge -> {sorted(post_cgs)})"
                            )

                        # Verify 2005 unvoiced bridge Tomoya lines were replaced, not replayed
                        br_old_tom_texts = {
                            _strip_context_text(m["old_text"])
                            for m in align.get("matched_tomoya_lines", [])
                            if br_o_s <= int(m["old_offset"]) < br_o_e and len(_strip_context_text(m["old_text"])) >= 6
                        }
                        opt1_non_steam_bodies = {
                            _strip_script_text_body(t) for t in branch_traces[1]["texts"]
                            if normalize_text(t) not in steam_texts
                        }
                        leaked_br_txts = sorted(br_old_tom_texts & opt1_non_steam_bodies)
                        if leaked_br_txts:
                            rep.fail(f"{sname} v2 bridge '{br_id}': unvoiced 2005 bridge texts leaked into Choice 1: {leaked_br_txts[:3]}")
                        else:
                            rep.ok(f"{sname} v2 bridge '{br_id}': ZERO unvoiced 2005 bridge Tomoya texts leaked into Choice 1")

                    # 6. Matched Tomoya lines voiced across all branches
                    matched_tom = align.get("matched_tomoya_lines", [])
                    if matched_tom:
                        tr1_full = trace_from_start_with_fixed_select(instrs, off_to_idx, ep0_idx, sel_idx, 1)
                        tr1_tom_set = {k[0] for k in tr1_full["koe_ids"] if k[3] == 5}
                        tr0_tom_set = {k[0] for k in tr0_full["koe_ids"] if k[3] == 5}
                        opt1_br_tom_set = {k[0] for k in branch_traces[1]["koe_ids"] if k[3] == 5}
                        tr2_tom_set: Optional[Set[int]] = None
                        opt2_br_tom_set: Optional[Set[int]] = None
                        if sel_ins.argc > 2:
                            tr2_full = trace_from_start_with_fixed_select(instrs, off_to_idx, ep0_idx, sel_idx, 2)
                            tr2_tom_set = {k[0] for k in tr2_full["koe_ids"] if k[3] == 5}
                            opt2_br_tom_set = {k[0] for k in branch_traces[2]["koe_ids"] if k[3] == 5}

                        tom_errs = []
                        for m in matched_tom:
                            skid = int(m["steam_koe_id"])
                            if skid not in tr0_tom_set:
                                tom_errs.append(f"{skid} missing in Choice 0")
                            if skid not in tr1_tom_set or skid not in opt1_br_tom_set:
                                tom_errs.append(f"{skid} missing in Choice 1 branch")
                            if tr2_tom_set is not None and (skid not in tr2_tom_set or skid not in opt2_br_tom_set):
                                tom_errs.append(f"{skid} missing in Choice 2 branch")
                        if tom_errs:
                            rep.fail(f"{sname} v2 matched Tomoya lines not voiced: {tom_errs[:6]}")
                        else:
                            rep.ok(
                                f"{sname} v2: all {len(matched_tom)} matched Tomoya lines voiced with Steam char=5 "
                                f"koePlay IDs across all {sel_ins.argc} branches"
                            )

            # Verify every in-scene 2005 select is NOT reachable from Opt 0 (Primary Canon) and has valid rejoin or clean route-split exits
            for sel_idx, sel_ins in in_scene_selects:
                if sel_idx in primary_visited_all:
                    rep.fail(f"{sname}: in-scene 2005 select@{sel_ins.offset:#x} leaked into Opt 0 (Primary Canon)!")
                rejoin_off, branch_traces = compute_branch_rejoin(instrs, off_to_idx, sel_idx, sel_ins.argc)
                print(
                    f"    In-Scene 2005 Select @ {sel_ins.offset:#x} ({sel_ins.argc} options): "
                    f"{sel_ins.select_choices} -> rejoin={hex(rejoin_off) if rejoin_off is not None else 'ROUTE_SPLIT/NONE'}"
                )
                if rejoin_off is None:
                    # Route-splitting choice (like SEEN0814 'Pursue her body.' / 'Refuse it.'): valid iff every branch cleanly reaches a scenario exit
                    all_clean_end = all(tr["reached_end"] for tr in branch_traces)
                    if sid == 814 and sel_ins.select_choices == ["Pursue her body.", "Refuse it."] and all_clean_end:
                        rep.ok(
                            f"{sname} route-split select@{sel_ins.offset:#x}: both branches exit cleanly "
                            f"(Pursue -> SEEN4814 bad end, Refuse -> SEEN0815 true route)"
                        )
                    else:
                        rep.fail(f"{sname} in-scene select@{sel_ins.offset:#x}: no rejoin point found!")

            # Special route-split verification for SEEN0814 ('Pursue her'/'Refuse her' in Choice 0 & 'Pursue her body.'/'Refuse it.' in Choice 1)
            if sid == 814:
                def get_exit_jumps(tr: Dict[str, Any]) -> Set[int]:
                    exits: Set[int] = set()
                    for vi in tr["visited_indices"]:
                        xi = instrs[vi]
                        if xi.kind == "func" and (xi.op_type, xi.op_mod, xi.op_code) == (0, 1, 11):
                            ints = extract_int_literals(xi.args_raw)
                            if ints:
                                exits.add(ints[0])
                    return exits

                steam_split = [(si, sins) for si, sins in mod_selects if sins.select_choices == ["Pursue her", "Refuse her"]]
                old_split = [(si, sins) for si, sins in mod_selects if sins.select_choices == ["Pursue her body.", "Refuse it."]]
                if len(steam_split) == 1 and len(old_split) == 1:
                    s_si, _ = steam_split[0]
                    o_si, _ = old_split[0]
                    s_pursue_ex = get_exit_jumps(trace_choice_option(instrs, off_to_idx, s_si, 0))
                    s_refuse_ex = get_exit_jumps(trace_choice_option(instrs, off_to_idx, s_si, 1))
                    o_pursue_tr = trace_choice_option(instrs, off_to_idx, o_si, 0)
                    o_refuse_tr = trace_choice_option(instrs, off_to_idx, o_si, 1)
                    o_pursue_ex = get_exit_jumps(o_pursue_tr)
                    o_refuse_ex = get_exit_jumps(o_refuse_tr)
                    o_refuse_hcg = sorted(set(o_refuse_tr["cgs"]) & EXPECTED_2005_CGS)
                    if (
                        s_pursue_ex == {4814}
                        and s_refuse_ex == {815}
                        and o_pursue_ex == {4814}
                        and o_refuse_ex == {815}
                        and not o_refuse_hcg
                    ):
                        rep.ok(
                            "SEEN0814: route-splitting choices verified (Choice 0 'Pursue'/'Refuse' and Choice 1 "
                            "'Pursue her body.'/'Refuse it.' both route cleanly to SEEN4814/SEEN0815 with 0 leaked HCGs on Refuse)"
                        )
                    else:
                        rep.fail(
                            f"SEEN0814: route-split targets mismatch! steam=({s_pursue_ex},{s_refuse_ex}), "
                            f"2005=({o_pursue_ex},{o_refuse_ex}), refuse_hcg={o_refuse_hcg}"
                        )
                else:
                    rep.fail(f"SEEN0814: expected 1 Steam split + 1 2005 split select, found {len(steam_split)}/{len(old_split)}")

            # Cross-check expected CGs & remapped 2005 voice IDs (v2-aware when v2_alignment.json is present)
            expected_cgs = set()
            expected_remapped_koes = set()
            if scene_map and "scripts" in scene_map and sname in scene_map["scripts"]:
                for entry in scene_map["scripts"][sname]:
                    expected_cgs.update(c.upper() for c in entry.get("cgs_2005_only", []))

            align_for_koe = (
                v2_alignment.get("scripts", {}).get(sname)
                if isinstance(v2_alignment, dict)
                else None
            )
            if align_for_koe is not None and voice_map is not None:
                old_to_new, _ = _flatten_voice_map(voice_map)
                v2005_off, v2005_len = v2005_idx[sid]
                _, v2005_bc = rl_parser.parse_seen_blob(
                    v2005_data[v2005_off : v2005_off + v2005_len], strict_lzss_eof=False, strict_header=False
                )
                v2005_instrs = rl_parser.parse_bytecode(v2005_bc)
                o_div = int(align_for_koe["old_diverge_offset"])
                o_rej = int(align_for_koe["old_rejoin_offset"])
                br_spans = [
                    (int(br["old_start_offset"]), int(br["old_end_offset"]))
                    for br in align_for_koe.get("mid_scene_bridges", [])
                ]
                for ins in v2005_instrs:
                    if not (o_div <= ins.offset < o_rej):
                        continue
                    if any(bs <= ins.offset < be for bs, be in br_spans):
                        continue
                    kc = extract_koe_call(ins)
                    if kc is not None:
                        mapped = old_to_new.get(kc[0])
                        if mapped is not None and mapped not in steam_koe_id_set and kc[0] not in mod_koe_counter:
                            expected_remapped_koes.add(mapped)
            elif scene_map and "scripts" in scene_map and sname in scene_map["scripts"] and voice_map:
                for entry in scene_map["scripts"][sname]:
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
                    rep.fail(
                        f"{sname}: {len(missing_remapped)}/{len(expected_remapped_koes)} expected v2 2005-only remapped koe IDs "
                        f"not referenced (sample: {missing_remapped[:5]})"
                    )
                else:
                    rep.ok(f"{sname}: all {len(expected_remapped_koes)} expected v2 2005-only remapped koePlay IDs present")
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
    bank_cache: Dict[int, Set[int]] = {}

    if not os.path.isdir(stage_koe_dir):
        rep.fail(f"stage\\koe directory does not exist: {stage_koe_dir}")
    else:
        for fn in sorted(os.listdir(stage_koe_dir)):
            if not fn.lower().endswith(".nwk"):
                continue
            m = re.match(r"^z(\d{4})\.nwk$", fn, re.IGNORECASE)
            staged_path = os.path.join(stage_koe_dir, fn)
            steam_path = str(paths.vanilla_steam_file(Path("koe") / fn))
            ids = verify_nwk_file(rep, staged_path, steam_path if os.path.exists(steam_path) else None, f"stage\\koe\\{fn}")
            if m:
                bank_cache[int(m.group(1))] = ids

    # Helper to load un-staged Steam bank on demand
    def get_bank(bank_num: int) -> Optional[Set[int]]:
        if bank_num in bank_cache:
            return bank_cache[bank_num]
        sp = str(paths.vanilla_steam_file(Path("koe") / f"z{bank_num:04d}.nwk"))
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

    v2_alignment = None
    v2_path = os.path.join(RESEARCH_DIR, "v2_alignment.json")
    if os.path.exists(v2_path):
        with open(v2_path, "r", encoding="utf-8") as f:
            v2_alignment = json.load(f)
        print(f"Loaded v2_alignment.json ({v2_path})")

    stage_data, stage_idx, steam_data, steam_idx = verify_seen_archive(rep)
    if stage_data is not None and stage_idx is not None:
        g00_refs, wav_refs, gan_refs, bgm_refs, koe_refs = verify_modified_scripts(
            rep, stage_data, stage_idx, steam_data, steam_idx, scene_map, voice_map, v2_alignment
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
