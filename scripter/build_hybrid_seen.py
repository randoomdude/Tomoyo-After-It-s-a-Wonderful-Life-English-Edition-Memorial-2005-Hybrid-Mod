#!/usr/bin/env python3
"""
Builds stage\Seen.txt for the Tomoyo After Hybrid Mod (Phase 1):
Integrates all 7 2005 Doki EN extra scenes (SEEN0628, SEEN0629, SEEN0630,
SEEN0701, SEEN0702, SEEN0814, SEEN5007) alongside Steam's Memorial Canon
voiced scenes with a native Steam 3-way choice prompt at each divergence point.
"""

from __future__ import annotations

import json
import re
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

SCRIPT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPT_DIR))

from rl_tool import (
    Instruction,
    Scenario,
    SeenArchive,
    assemble_scenario,
    make_assign_const,
    make_goto,
    make_goto_if_var_eq,
    make_int_lit,
    make_var_ref,
    parse_bytecode,
    validate_instructions,
)

sys.path.insert(0, str(SCRIPT_DIR.parent))
import paths

STEAM_SEEN = paths.STEAM_DIR / "Seen.txt"
OLD_SEEN = paths.PC2005_DIR / "Seen.txt"
HYBRID_ROOT = paths.REPO_ROOT
VOICE_MAP_PATH = paths.ASSETS_DIR / "voice_id_map.json"
STAGE_SEEN = paths.STAGE_DIR / "Seen.txt"

# Unused save-persisted integer variable across all 183 Steam scenarios: intF[1950] (bank 0x05, idx 1950)
CHOICE_BANK = 0x05
CHOICE_IDX = 1950


# Exact instruction-boundary splice configuration for all 7 Phase 1 scripts:
# (steam_div, steam_rej, old_div, old_rej, restore_bg, restore_bgm, choice_labels, extra_ext_targets)
SCENE_CONFIGS = {
    628: {
        "steam_div": 11425,
        "steam_rej": 40027,
        "old_div": 13862,
        "old_rej": 48285,
        "restore_bg": "BG001AN1",
        "restore_bgm": None,  # BGM07 unchanged
        "choices": [
            "Memorial Canon (Voiced)",
            "Memorial Canon + 2005 Extra Scene",
            "2005 Extra Scene Instead",
        ],
    },
    629: {
        "steam_div": 13360,
        "steam_rej": 24008,
        "old_div": 13838,
        "old_rej": 87901,
        "restore_bg": "BG001AY",
        "restore_bgm": "BGM01",
        "choices": [
            "Memorial Canon (Voiced)",
            "Memorial Canon + 2005 Extra Scene",
            "2005 Extra Scene Instead",
        ],
        # External jump target 89974 in 2005 SEEN0629 (Tomoyo leaves early) -> clear sprites + Steam @25909
        "ext_target_steam": {89974: 25909},
    },
    630: {
        "steam_div": 11349,
        "steam_rej": 36970,
        "old_div": 9415,
        "old_rej": 41581,
        "restore_bg": "BG001AY",
        "restore_bgm": "BGM02",
        "choices": [
            "Memorial Canon (Voiced)",
            "Memorial Canon + 2005 Extra Scene",
            "2005 Extra Scene Instead",
        ],
    },
    701: {
        "steam_div": 6419,
        "steam_rej": 45143,
        "old_div": 7204,
        "old_rej": 34537,
        "restore_bg": "BG001AY",
        "restore_bgm": "BGM02",
        "choices": [
            "Memorial Canon (Voiced)",
            "Memorial Canon + 2005 Extra Scene",
            "2005 Extra Scene Instead",
        ],
    },
    702: {
        "steam_div": 5073,
        "steam_rej": 31641,
        "old_div": 5926,
        "old_rej": 48153,
        "restore_bg": "BG001AY",
        "restore_bgm": "BGM02",
        "choices": [
            "Memorial Canon (Voiced)",
            "Memorial Canon + 2005 Extra Scene",
            "2005 Extra Scene Instead",
        ],
    },
    814: {
        "steam_div": 10868,
        "steam_rej": 21551,
        "old_div": 13588,
        "old_rej": 77098,
        "restore_bg": "BG024",
        "restore_bgm": "BGM09",
        "choices": [
            "Memorial Canon (Voiced)",
            "Memorial Canon + 2005 Extra Scene",
            "2005 Extra Scene Instead",
        ],
    },
    5007: {
        "steam_div": 37478,
        "steam_rej": 49910,
        "old_div": 42026,
        "old_rej": 81460,
        "restore_bg": "BG001AN2",
        "restore_bgm": "BGM04B",
        "choices": [
            "Memorial Canon (Voiced)",
            "Memorial Canon + 2005 Original Scene",
            "2005 Original Scene Instead",
        ],
    },
}


# ---------------------------------------------------------------------------
# Native Steam bytecode builders
# ---------------------------------------------------------------------------

def make_func_noargs(op_type: int, op_module: int, op_code: int, overload: int = 0) -> Instruction:
    raw = struct.pack("<BBBHHB", 0x23, op_type, op_module, op_code, 0, overload)
    return Instruction(-1, "FUNC", raw, op_type, op_module, op_code, 0, overload)


def make_select(options: List[str], base_line: int = 900) -> Instruction:
    """Emit exact Steam native select: # 00 02 01 00 <argc:u16> 00 { \\n<u16>"opt1" ... \\n<u16> }."""
    argc = len(options)
    hdr = struct.pack("<BBBHHB", 0x23, 0, 2, 1, argc, 0)
    body = bytearray(b"{")
    for i, opt in enumerate(options):
        body.extend(b"\n" + struct.pack("<H", base_line + i))
        enc = opt.replace("\\", "\\\\").replace('"', '\\"').encode("cp932")
        body.extend(b'"' + enc + b'"')
    body.extend(b"\n" + struct.pack("<H", base_line + argc))
    body.extend(b"}")
    return Instruction(-1, "FUNC", hdr + bytes(body), 0, 2, 1, argc, 0)


def make_store_to_var(bank: int, idx: int) -> Instruction:
    raw = make_var_ref(bank, idx) + b"\x5C\x1E\x24\xC8"
    return Instruction(-1, "EXPR", raw)


def make_strcpy_strS(idx: int, bare_name: str) -> Instruction:
    # #\x01\x0a\x00\x00\x02\x00\x00($\x12[$\xff<idx>],<bare_name>)
    hdr = struct.pack("<BBBHHB", 0x23, 1, 10, 0, 2, 0)
    args = b"(" + make_var_ref(0x12, idx) + b"," + bare_name.encode("ascii") + b")"
    return Instruction(-1, "FUNC", hdr + args, 1, 10, 0, 2, 0)


def make_farcall(seen_id: int, entrypoint: int = 0) -> Instruction:
    hdr = struct.pack("<BBBHHB", 0x23, 0, 1, 12, 2, 1)
    args = b"(" + make_int_lit(seen_id) + make_int_lit(entrypoint) + b")"
    return Instruction(-1, "FUNC", hdr + args, 0, 1, 12, 2, 1)


def make_bgm_play(bgm_name: str) -> Instruction:
    hdr = struct.pack("<BBBHHB", 0x23, 1, 20, 0, 1, 0)
    args = b"(" + bgm_name.encode("ascii") + b")"
    return Instruction(-1, "FUNC", hdr + args, 1, 20, 0, 1, 0)


def make_restore_scene_state(bg_name: Optional[str], bgm_name: Optional[str], clear_sprites: bool = True) -> List[Instruction]:
    """Emit native Steam Tomoyo After BG/sprite/BGM restore sequence."""
    out: List[Instruction] = []
    if bgm_name:
        out.append(make_bgm_play(bgm_name))
    if bg_name:
        out.append(make_strcpy_strS(1000, bg_name))
        out.append(make_assign_const(0x05, 1218, 1))
        out.append(make_func_noargs(1, 4, 210))
        out.append(make_func_noargs(1, 4, 215))
    if clear_sprites:
        out.append(make_assign_const(0x05, 1212, 0))
        out.append(make_assign_const(0x05, 1213, 3))
        out.append(make_assign_const(0x05, 1214, 0))
        out.append(make_strcpy_strS(1001, "NONE"))
        out.append(make_assign_const(0x05, 1215, 0))
        out.append(make_strcpy_strS(1002, "NONE"))
        out.append(make_assign_const(0x05, 1216, 0))
        out.append(make_strcpy_strS(1003, "NONE"))
        out.append(make_assign_const(0x05, 1217, 0))
        # $05[1224] = $05[1223]
        out.append(Instruction(-1, "EXPR", make_var_ref(0x05, 1224) + b"\x5C\x1E" + make_var_ref(0x05, 1223)))
        out.append(make_farcall(9050, 0))
        out.append(make_assign_const(0x05, 1218, 0))
        out.append(make_func_noargs(1, 4, 211))
        out.append(make_func_noargs(1, 4, 216))
    return out


# ---------------------------------------------------------------------------
# 2005 rlBabel -> Native Steam Text/Select/koePlay converter
# ---------------------------------------------------------------------------

SPELLING_HARMONIZE = [
    (re.compile(r"\bapologise\b"), "apologize"),
    (re.compile(r"\bapologised\b"), "apologized"),
    (re.compile(r"\bapologising\b"), "apologizing"),
    (re.compile(r"\bcoloured\b"), "colored"),
    (re.compile(r"\bcolour\b"), "color"),
    (re.compile(r"\bskilfully\b"), "skillfully"),
    (re.compile(r"\bfavour\b"), "favor"),
    (re.compile(r"\brealise\b"), "realize"),
    (re.compile(r"\brealised\b"), "realized"),
    (re.compile(r"\brealising\b"), "realizing"),
]


def _extract_quoted_bytes(raw: bytes) -> Optional[bytes]:
    q1 = raw.find(b'"')
    if q1 < 0:
        return None
    q2 = raw.rfind(b'"')
    if q2 <= q1:
        return None
    return raw[q1 + 1 : q2]


def _clean_rlbabel_text(raw_inner: bytes) -> Tuple[Optional[str], str]:
    """
    Decode an rlBabel strS[1900] string into (speaker_or_None, dialogue_text).
    - \x01Speaker\x02 -> speaker
    - \x08 -> '"'
    - Fullwidth punctuation -> ASCII
    - Strip trailing space added by rlBabel
    """
    speaker: Optional[str] = None
    body = raw_inner
    if body.startswith(b"\x01") and b"\x02" in body:
        sep = body.find(b"\x02")
        speaker = body[1:sep].decode("cp932", errors="replace").strip()
        body = body[sep + 1 :]

    # Replace \x08 with literal quote char before decoding
    body = body.replace(b"\x08", b'"')
    text = body.decode("cp932", errors="replace")

    # Normalize fullwidth punctuation to clean ASCII (matching Steam English)
    trans = str.maketrans({
        "\u2019": "'",  # ’
        "\u2018": "'",  # ‘
        "\u201c": '"',  # “
        "\u201d": '"',  # ”
        "\uff1f": "?",  # ？
        "\uff01": "!",  # ！
        "\uff08": "(",  # （
        "\uff09": ")",  # ）
    })
    text = text.translate(trans)

    # Strip trailing space added by rlBabel word-wrapper
    if text.endswith(" "):
        text = text[:-1]

    # Harmonize common UK spellings to Steam US style
    for pat, repl in SPELLING_HARMONIZE:
        text = pat.sub(repl, text)

    return speaker, text


def make_steam_text_insn(speaker: Optional[str], text: str) -> Instruction:
    """Emit native Steam TEXT instruction: [【"Speaker"】]"text" with escaped quotes."""
    # Unescape any pre-escaped \" first, then escape cleanly
    clean = text.replace('\\"', '"').replace("\\", "\\\\").replace('"', '\\"')
    enc_text = clean.encode("cp932", errors="replace")
    if speaker:
        enc_sp = speaker.replace('"', '\\"').encode("cp932", errors="replace")
        raw = b'\x81\x79"' + enc_sp + b'"\x81\x7a"' + enc_text + b'"'
    else:
        raw = b'"' + enc_text + b'"'
    return Instruction(-1, "TEXT", raw)


def _get_strS_idx(ins: Instruction) -> Optional[int]:
    if ins.kind == "FUNC" and ins.op_type == 1 and ins.op_module == 10:
        m = re.search(rb"\(\$\x12\[\$\xff(....)\]", ins.raw, re.S)
        if m:
            return struct.unpack("<i", m.group(1))[0]
    return None


def _remap_koeplay(ins: Instruction, voice_map: Dict[str, int]) -> Tuple[Instruction, int, int]:
    """Remap koePlay (1, 23, 0) ID using voice_map. Returns (new_ins, old_id, new_id)."""
    m = re.search(rb"\(\$\xff(....)", ins.raw, re.S)
    if not m:
        raise ValueError(f"Could not parse koePlay ID in {ins.raw!r}")
    old_id = struct.unpack("<i", m.group(1))[0]
    key = str(old_id)
    if key not in voice_map:
        raise KeyError(f"koePlay ID {old_id} missing from voice_id_map.json")
    new_id = int(voice_map[key])
    start, end = m.span(1)
    new_raw = ins.raw[:start] + struct.pack("<i", new_id) + ins.raw[end:]
    new_ins = Instruction(
        offset=-1,
        kind="FUNC",
        raw=new_raw,
        op_type=ins.op_type,
        op_module=ins.op_module,
        op_code=ins.op_code,
        argc=ins.argc,
        overload=ins.overload,
    )
    return new_ins, old_id, new_id


def convert_2005_slice(
    sid: int,
    old_sc: Scenario,
    old_insns: List[Instruction],
    old_div: int,
    old_rej: int,
    steam_sc: Scenario,
    voice_map: Dict[str, int],
    ext_target_labels: Dict[int, str],
) -> Tuple[List[Instruction], Dict[str, int]]:
    """
    Convert 2005 instructions in [old_div, old_rej) into native Steam instructions:
    - Strip ALL rlBabel calls (strclear strS[1901], strcpy strS[1900], gosub rlBabel_helper,
      strcpy strS[1903..1910] for select, ###PRINT inside select)
    - Re-emit dialogue & speaker names in native Steam format
    - Re-emit 2005 selects in native Steam format
    - Remap all koePlay IDs using voice_map
    - Append unique kidoku IDs to steam_sc.kidoku
    - Preserve all internal 2005 jumps via symbolic labels
    """
    rlbabel_cutoff = len(old_sc.bytecode) - 1000
    slice_insns = [ins for ins in old_insns if old_div <= ins.offset < old_rej]

    # Collect all internal jump targets so we know which offsets need labels
    needed_targets: set[int] = set()
    for ins in slice_insns:
        for t in ins.get_jump_targets():
            if ins.op_code == 5 and t >= rlbabel_cutoff:
                continue  # rlBabel helper gosub
            if old_div <= t < old_rej:
                needed_targets.add(t)
            elif t == old_rej:
                pass  # will map to L_REJOIN
            elif t in ext_target_labels:
                pass
            else:
                raise ValueError(
                    f"SEEN{sid:04d}: Unexpected external jump in 2005 slice from @{ins.offset} to @{t}"
                )

    out: List[Instruction] = []
    pending_labels: List[str] = []
    select_opts: Dict[int, str] = {}
    stats = {"lines": 0, "koe_remapped": 0, "selects_converted": 0, "rlbabel_stripped": 0}
    next_kidoku_line = max(steam_sc.kidoku) + 10 if steam_sc.kidoku else 10000

    def emit(new_ins: Instruction) -> None:
        nonlocal pending_labels
        if pending_labels:
            # If multiple stripped offsets coalesce onto one emitted instruction,
            # emit zero-effect LINE markers for extra labels so every label is unique!
            for extra_lbl in pending_labels[:-1]:
                marker = Instruction(-1, "LINE", b"\n\x00\x00", label=extra_lbl)
                out.append(marker)
            new_ins.label = pending_labels[-1]
            pending_labels = []
        out.append(new_ins)

    for ins in slice_insns:
        if ins.offset in needed_targets:
            pending_labels.append(f"OLD_{sid}_{ins.offset}")

        # 1. Strip rlBabel helper gosubs
        if ins.kind == "FUNC" and ins.op_type == 0 and ins.op_module == 1 and ins.op_code == 5:
            tgt = ins.get_jump_targets()[0]
            if tgt >= rlbabel_cutoff:
                stats["rlbabel_stripped"] += 1
                continue

        # 2. Strip/convert rlBabel strS[1900..1910] operations
        str_idx = _get_strS_idx(ins)
        if str_idx is not None and 1900 <= str_idx <= 1920:
            if str_idx == 1901 and ins.op_code == 100:
                # strclear(strS[1901]) -> strip
                stats["rlbabel_stripped"] += 1
                continue
            elif str_idx == 1900 and ins.op_code == 0:
                # strcpy(strS[1900], "...") -> native Steam TEXT!
                q = _extract_quoted_bytes(ins.raw)
                if q is None:
                    raise ValueError(f"SEEN{sid:04d} @{ins.offset}: strS[1900] without quotes: {ins.raw!r}")
                speaker, text = _clean_rlbabel_text(q)
                emit(make_steam_text_insn(speaker, text))
                stats["lines"] += 1
                continue
            elif 1903 <= str_idx <= 1915 and ins.op_code == 0:
                # strcpy(strS[1903+k], "option") -> buffer for upcoming select
                q = _extract_quoted_bytes(ins.raw)
                if q is not None:
                    _, opt_text = _clean_rlbabel_text(q)
                    select_opts[str_idx] = opt_text
                    stats["rlbabel_stripped"] += 1
                    continue
            raise ValueError(f"SEEN{sid:04d} @{ins.offset}: Unhandled rlBabel strS[{str_idx}] op={ins.op_code}: {ins.raw!r}")

        # 3. Convert 2005 rlBabel select (###PRINT($12[1903..])) -> native Steam select
        if ins.kind == "FUNC" and ins.op_type == 0 and ins.op_module == 2 and ins.op_code == 1:
            if b"###PRINT(" in ins.raw:
                refs = [
                    struct.unpack("<i", m.group(1))[0]
                    for m in re.finditer(rb"###PRINT\(\$\x12\[\$\xff(....)\]\)", ins.raw, re.S)
                ]
                opts = [select_opts[r] for r in refs]
                select_opts.clear()
                emit(make_select(opts, base_line=950))
                stats["selects_converted"] += 1
                continue

        # 4. Remap KIDOKU indices cleanly into steam_sc.kidoku
        if ins.kind == "KIDOKU":
            new_k_idx = len(steam_sc.kidoku)
            steam_sc.kidoku.append(next_kidoku_line)
            next_kidoku_line += 1
            op_byte = ins.raw[0:1]
            emit(Instruction(-1, "KIDOKU", op_byte + struct.pack("<H", new_k_idx)))
            continue

        # 5. Remap koePlay IDs
        if ins.kind == "FUNC" and ins.op_type == 1 and ins.op_module == 23 and ins.op_code == 0:
            remapped, _, _ = _remap_koeplay(ins, voice_map)
            emit(remapped)
            stats["koe_remapped"] += 1
            continue

        # 6. Strip rlBabel select-prep calldll (2, 1, 12) calls (e.g. calldll(1, 200, -1, strS[1903], ...))
        if ins.kind == "FUNC" and ins.op_type == 2 and ins.op_module == 1 and ins.op_code == 12:
            stats["rlbabel_stripped"] += 1
            continue

        # 7. Remap internal / boundary jump targets symbolically
        if ins.jump_rel_offsets:
            j_labels: List[str] = []
            for t in ins.get_jump_targets():
                if old_div <= t < old_rej:
                    j_labels.append(f"OLD_{sid}_{t}")
                elif t == old_rej:
                    j_labels.append(f"L_REJOIN_{sid}")
                elif t in ext_target_labels:
                    j_labels.append(ext_target_labels[t])
                else:
                    raise ValueError(f"SEEN{sid:04d} @{ins.offset}: Unmapped jump target {t}")
            copied = Instruction(
                offset=-1,
                kind=ins.kind,
                raw=ins.raw,
                op_type=ins.op_type,
                op_module=ins.op_module,
                op_code=ins.op_code,
                argc=ins.argc,
                overload=ins.overload,
                jump_rel_offsets=list(ins.jump_rel_offsets),
                jump_labels=j_labels,
            )
            emit(copied)
            continue

        # 8. Copy all other standard RealLive instructions as-is
        emit(
            Instruction(
                offset=-1,
                kind=ins.kind,
                raw=ins.raw,
                op_type=ins.op_type,
                op_module=ins.op_module,
                op_code=ins.op_code,
                argc=ins.argc,
                overload=ins.overload,
            )
        )

    # Flush any trailing pending labels
    for lbl in pending_labels:
        out.append(Instruction(-1, "LINE", b"\n\x00\x00", label=lbl))

    return out, stats


# ---------------------------------------------------------------------------
# Main patcher for one scenario
# ---------------------------------------------------------------------------

def patch_scenario(
    sid: int,
    steam_raw: bytes,
    old_raw: bytes,
    voice_map: Dict[str, int],
) -> Tuple[bytes, Dict[str, int]]:
    cfg = SCENE_CONFIGS[sid]
    steam_sc = Scenario.parse_raw(steam_raw)
    old_sc = Scenario.parse_raw(old_raw)
    steam_insns = parse_bytecode(steam_sc.bytecode)
    old_insns = parse_bytecode(old_sc.bytecode)

    sd = cfg["steam_div"]
    sr = cfg["steam_rej"]
    od = cfg["old_div"]
    or_ = cfg["old_rej"]

    # Locate exact indices in steam_insns
    div_idx = next(i for i, ins in enumerate(steam_insns) if ins.offset == sd)
    rej_idx = next(i for i, ins in enumerate(steam_insns) if ins.offset == sr)

    ext_target_steam: Dict[int, int] = cfg.get("ext_target_steam", {})
    ext_target_labels: Dict[int, str] = {old_t: f"L_EXT_{sid}_{old_t}" for old_t in ext_target_steam}

    # Convert 2005 slice (also appends new kidoku entries to steam_sc.kidoku)
    old_converted, stats = convert_2005_slice(
        sid, old_sc, old_insns, od, or_, steam_sc, voice_map, ext_target_labels
    )

    # Build new instruction stream:
    #   [0 .. div_idx)                   <- Steam pre-diverge
    #   <CHOICE PROMPT>                  <- Native Steam 3-way select -> intF[1950]
    #     if intF[1950] == 2 -> L_OLD_START
    #   [div_idx .. rej_idx)             <- Steam Memorial Canon (100% intact!)
    #   if intF[1950] == 0 -> L_REJOIN   <- Choice 0 skips straight to L_REJOIN
    #   <RESTORE PRE-DIVERGE BG/BGM>     <- Choice 1 transitions cleanly into 2005 Extra Scene
    #   L_OLD_START:
    #   <converted 2005 slice>
    #   goto L_REJOIN (implicit fallthrough, or explicit before ext stubs)
    #   [optional L_EXT_* stubs -> clear sprites + goto Steam target]
    #   L_REJOIN:
    #   [rej_idx .. end)                 <- Steam post-rejoin (100% intact!)

    lbl_old_start = f"L_OLD_START_{sid}"
    lbl_rejoin = f"L_REJOIN_{sid}"

    new_insns: List[Instruction] = []
    # Track original Steam offset -> index in new_insns (so we build orig_offset_map!)
    steam_orig_to_new_idx: Dict[int, int] = {}

    def add_steam_range(lo: int, hi: int, first_label: Optional[str] = None) -> None:
        for k in range(lo, hi):
            orig = steam_insns[k]
            copied = Instruction(
                offset=orig.offset,
                kind=orig.kind,
                raw=orig.raw,
                op_type=orig.op_type,
                op_module=orig.op_module,
                op_code=orig.op_code,
                argc=orig.argc,
                overload=orig.overload,
                jump_rel_offsets=list(orig.jump_rel_offsets),
            )
            if k == lo and first_label:
                copied.label = first_label
            # If any ext_target_steam points to this Steam offset, give it a label too
            for old_t, st_t in ext_target_steam.items():
                if orig.offset == st_t:
                    if copied.label is None:
                        copied.label = f"L_STEAM_{sid}_{st_t}"
            steam_orig_to_new_idx[orig.offset] = len(new_insns)
            new_insns.append(copied)

    # 1. Pre-diverge Steam
    add_steam_range(0, div_idx)

    # 2. Native Steam 3-way choice prompt
    # If anything in Steam jumped to `sd`, we want it to land on the choice prompt!
    choice_start_idx = len(new_insns)
    new_insns.append(make_func_noargs(1, 31, 1))  # select prep (matches Steam SEEN0630)
    new_insns.append(make_select(cfg["choices"], base_line=900))
    new_insns.append(make_store_to_var(CHOICE_BANK, CHOICE_IDX))
    new_insns.append(make_func_noargs(1, 31, 1))  # select cleanup
    new_insns.append(make_goto_if_var_eq(CHOICE_BANK, CHOICE_IDX, 2, lbl_old_start))

    # 3. Steam Memorial Canon [div_idx .. rej_idx) — 100% intact!
    add_steam_range(div_idx, rej_idx)
    # Note: keep steam_orig_to_new_idx[sd] pointing to choice_start_idx if nothing inside jumps back to sd
    # (we already verified 0 Steam jumps cross [sd, sr)).

    # 4. After Memorial Canon: if Choice 0 (Memorial Canon only), jump straight to L_REJOIN
    new_insns.append(make_goto_if_var_eq(CHOICE_BANK, CHOICE_IDX, 0, lbl_rejoin))

    # 5. Choice 1 transition: restore pre-diverge BG/BGM + clear sprites before 2005 Extra Scene
    new_insns.extend(make_restore_scene_state(cfg["restore_bg"], cfg["restore_bgm"], clear_sprites=True))

    # 6. L_OLD_START + converted 2005 slice
    old_start_marker = Instruction(-1, "LINE", b"\n\x00\x00", label=lbl_old_start)
    new_insns.append(old_start_marker)
    new_insns.extend(old_converted)

    # 7. If there are external target stubs (SEEN0629 early leave), jump over them to L_REJOIN
    if ext_target_steam:
        new_insns.append(make_goto(lbl_rejoin))
        for old_t, st_t in ext_target_steam.items():
            stub_lbl = ext_target_labels[old_t]
            stub_marker = Instruction(-1, "LINE", b"\n\x00\x00", label=stub_lbl)
            new_insns.append(stub_marker)
            # Clear sprites cleanly before jumping to Steam's "She leaves the room..."
            new_insns.extend(make_restore_scene_state(bg_name=None, bgm_name=None, clear_sprites=True))
            new_insns.append(make_goto(f"L_STEAM_{sid}_{st_t}"))

    # 8. L_REJOIN + Steam post-rejoin [rej_idx .. end)
    add_steam_range(rej_idx, len(steam_insns), first_label=lbl_rejoin)

    # Compute exact new byte offsets for every instruction in new_insns
    new_offsets: List[int] = []
    cur = 0
    for ins in new_insns:
        new_offsets.append(cur)
        cur += len(ins.raw)

    orig_offset_map: Dict[int, int] = {
        orig_off: new_offsets[idx] for orig_off, idx in steam_orig_to_new_idx.items()
    }

    # Assemble + relocate ALL jumps, entrypoints, z_minus_one, z_minus_two
    rebuilt = assemble_scenario(steam_sc, new_insns, orig_offset_map)

    # Self-verify decompressed bytecode before compressing
    verify_insns = parse_bytecode(rebuilt.bytecode)
    errs = validate_instructions(rebuilt, verify_insns)
    if errs:
        raise RuntimeError(f"SEEN{sid:04d} post-assembly validation failed: {errs[:5]}")

    # Verify ZERO calldll (2, 1, 12) and ZERO strS[1900..1910] remain
    for vi in verify_insns:
        if vi.kind == "FUNC" and vi.op_type == 2 and vi.op_module == 1 and vi.op_code == 12:
            raise RuntimeError(f"SEEN{sid:04d}: Residual calldll at @{vi.offset}!")
        sidx = _get_strS_idx(vi)
        if sidx is not None and 1900 <= sidx <= 1920:
            raise RuntimeError(f"SEEN{sid:04d}: Residual rlBabel strS[{sidx}] at @{vi.offset}!")
        if b"###PRINT(" in vi.raw:
            raise RuntimeError(f"SEEN{sid:04d}: Residual ###PRINT at @{vi.offset}!")

    repacked = rebuilt.to_raw()

    # Round-trip decompress verification
    reparsed = Scenario.parse_raw(repacked)
    assert reparsed.bytecode == rebuilt.bytecode, f"SEEN{sid:04d} LZSS round-trip mismatch!"

    stats["orig_bytes"] = len(steam_sc.bytecode)
    stats["new_bytes"] = len(rebuilt.bytecode)
    stats["kidoku_count"] = len(rebuilt.kidoku)
    return repacked, stats


def main() -> None:
    print("Loading Steam Seen.txt, 2005 Seen.txt, and voice_id_map.json...")
    arc_steam = SeenArchive.from_file(STEAM_SEEN)
    arc_old = SeenArchive.from_file(OLD_SEEN)
    voice_map: Dict[str, int] = json.loads(VOICE_MAP_PATH.read_text(encoding="utf-8"))
    print(f"  Steam scenarios: {len(arc_steam.scenarios)}, 2005 scenarios: {len(arc_old.scenarios)}, voice_map entries: {len(voice_map)}")

    out_scenarios = dict(arc_steam.scenarios)
    for sid in sorted(SCENE_CONFIGS.keys()):
        print(f"Patching SEEN{sid:04d}...")
        repacked, stats = patch_scenario(sid, arc_steam.scenarios[sid], arc_old.scenarios[sid], voice_map)
        out_scenarios[sid] = repacked
        print(
            f"  SEEN{sid:04d} OK: {stats['orig_bytes']}B -> {stats['new_bytes']}B, "
            f"+{stats['lines']} 2005 lines, {stats['koe_remapped']} koePlay remapped, "
            f"{stats['selects_converted']} selects converted, {stats['rlbabel_stripped']} rlBabel ops stripped, "
            f"kidoku={stats['kidoku_count']}"
        )

    print(f"Writing all {len(out_scenarios)} scenarios to {STAGE_SEEN}...")
    out_arc = SeenArchive(out_scenarios)
    out_arc.write(STAGE_SEEN)

    # Full archive reload & sanity check
    reloaded = SeenArchive.from_file(STAGE_SEEN)
    assert len(reloaded.scenarios) == 183, f"Expected 183 scenarios, got {len(reloaded.scenarios)}"
    for sid in sorted(SCENE_CONFIGS.keys()):
        sc = Scenario.parse_raw(reloaded.scenarios[sid])
        insns = parse_bytecode(sc.bytecode)
        errs = validate_instructions(sc, insns)
        assert not errs, f"Reload validation failed on SEEN{sid:04d}: {errs[:3]}"
    print(f"SUCCESS! {STAGE_SEEN} written ({STAGE_SEEN.stat().st_size:,} bytes) and verified across all 7 patched scenarios + 183 archive slots.")


if __name__ == "__main__":
    main()
