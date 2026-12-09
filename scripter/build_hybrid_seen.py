#!/usr/bin/env python3
"""
Builds stage\Seen.txt for the Tomoyo After Hybrid Mod (v2 — Deduplicated + Voiced):
Integrates all 7 2005 Doki EN extra scenes (SEEN0628, SEEN0629, SEEN0630,
SEEN0701, SEEN0702, SEEN0814, SEEN5007) alongside Steam's Memorial Canon
voiced scenes using exact v2 alignment data (research/v2_alignment.json):
  - Tightened diverge/rejoin boundaries so shared lead-ins and shared endings
    play ONCE in Steam's voiced Memorial bytecode (preserving Tomoya's voice).
  - Deduplicated Combined branches (Choice 1) that trim overlapping Memorial
    preludes/epilogues so zero shared lines or voice clips replay.
  - Chronological mid-scene voiced bridge weaving (SEEN0814: 2005 HCG11 ->
    Steam's 44-line voiced middle bridge -> 2005 HCG10 -> Steam rejoin) with
    2 non-redundant choices.
  - Steam Tomoya koePlay injection for matched Tomoya lines inside 2005 segments.
"""

from __future__ import annotations

import json
import re
import struct
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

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

STEAM_SEEN = paths.vanilla_steam_file("Seen.txt")
OLD_SEEN = paths.PC2005_DIR / "Seen.txt"
HYBRID_ROOT = paths.REPO_ROOT
VOICE_MAP_PATH = paths.ASSETS_DIR / "voice_id_map.json"
V2_ALIGNMENT_PATH = paths.RESEARCH_DIR / "v2_alignment.json"
STAGE_SEEN = paths.STAGE_DIR / "Seen.txt"

# Unused save-persisted integer variable across all 183 Steam scenarios: intF[1950] (bank 0x05, idx 1950)
CHOICE_BANK = 0x05
CHOICE_IDX = 1950

# Per-script visual/audio transition and external-jump metadata complementing v2_alignment.json
SCENE_VISUAL_CONFIGS: Dict[int, dict] = {
    628: {
        "restore_bg": "BG001AN1",
        "restore_bgm": None,  # BGM07 unchanged
        # 2005 early-finish jumps target 47597 (just past $05[1]=1 at 47579) -> map directly to L_REJOIN
        "ext_target_rejoin": [47597],
    },
    629: {
        "restore_bg": "BG001AY",
        "restore_bgm": "BGM01",
        # External jump target 89974 in 2005 SEEN0629 (Tomoyo leaves early) -> clear sprites + Steam @25909
        "ext_target_steam": {89974: 25909},
    },
    630: {
        "restore_bg": "BG001AY",
        "restore_bgm": "BGM02",
    },
    701: {
        "restore_bg": "BG001AY",
        "restore_bgm": "BGM02",
    },
    702: {
        "restore_bg": "BG001AY",
        "restore_bgm": "BGM02",
    },
    814: {
        "restore_bg": "BG024",
        "restore_bgm": "BGM09",
        # 2005 "Refuse it." choice jumps to 78544 -> clear sprites + Steam @22701 (exact Steam refuse target)
        "ext_target_steam": {78544: 22701},
        # Exit Steam voiced middle bridge right before KURO fade @20495 so 2005 HCG10 starts seamlessly on BG024 + CGTM10
        "bridge_steam_end_override": 20495,
    },
    5007: {
        "restore_bg": "BG001AN2",
        "restore_bgm": "BGM04B",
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


def make_koeplay(koe_id: int, char_id: int = 5) -> Instruction:
    """Emit native Steam koePlay(koe_id, char_id): # 01 17 00 00 02 00 01 ($ff<koe_id>$ff<char_id>)."""
    hdr = struct.pack("<BBBHHB", 0x23, 1, 23, 0, 2, 1)
    args = b"(" + make_int_lit(koe_id) + make_int_lit(char_id) + b")"
    return Instruction(-1, "FUNC", hdr + args, 1, 23, 0, 2, 1)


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
    rejoin_label: str,
    tomoya_voice_inject: Dict[int, int],
    slice_tag: str = "main",
    next_kidoku_line: Optional[int] = None,
) -> Tuple[List[Instruction], Dict[str, int], int]:
    """
    Convert 2005 instructions in [old_div, old_rej) into native Steam instructions:
    - Strip ALL rlBabel calls (strclear strS[1901], strcpy strS[1900], gosub rlBabel_helper,
      strcpy strS[1903..1910] for select, ###PRINT inside select)
    - Re-emit dialogue & speaker names in native Steam format
    - Inject Steam Tomoya koePlay(steam_koe_id, 5) for matched Tomoya lines
    - Re-emit 2005 selects in native Steam format
    - Remap all 2005 koePlay IDs using voice_map
    - Append unique kidoku IDs to steam_sc.kidoku
    - Preserve all internal 2005 jumps via symbolic labels
    """
    rlbabel_cutoff = len(old_sc.bytecode) - 1000
    slice_insns = [ins for ins in old_insns if old_div <= ins.offset < old_rej]
    lbl_prefix = f"OLD_{sid}_{slice_tag}"

    # Collect all internal jump targets so we know which offsets need labels
    needed_targets: Set[int] = set()
    for ins in slice_insns:
        for t in ins.get_jump_targets():
            if ins.op_code == 5 and t >= rlbabel_cutoff:
                continue  # rlBabel helper gosub
            if old_div <= t < old_rej:
                needed_targets.add(t)
            elif t == old_rej:
                pass  # will map to rejoin_label
            elif t in ext_target_labels:
                pass
            else:
                raise ValueError(
                    f"SEEN{sid:04d} ({slice_tag}): Unexpected external jump in 2005 slice from @{ins.offset} to @{t}"
                )

    out: List[Instruction] = []
    pending_labels: List[str] = []
    select_opts: Dict[int, str] = {}
    stats = {
        "lines": 0,
        "koe_remapped": 0,
        "tomoya_koe_injected": 0,
        "selects_converted": 0,
        "rlbabel_stripped": 0,
    }
    if next_kidoku_line is None:
        next_kidoku_line = max(steam_sc.kidoku) + 10 if steam_sc.kidoku else 10000

    expected_tomoya_offs = {off for off in tomoya_voice_inject if old_div <= off < old_rej}
    injected_tomoya_offs: Set[int] = set()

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
            pending_labels.append(f"{lbl_prefix}_{ins.offset}")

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
                # strcpy(strS[1900], "...") -> optional Tomoya koePlay + native Steam TEXT!
                q = _extract_quoted_bytes(ins.raw)
                if q is None:
                    raise ValueError(f"SEEN{sid:04d} @{ins.offset}: strS[1900] without quotes: {ins.raw!r}")
                speaker, text = _clean_rlbabel_text(q)
                if ins.offset in tomoya_voice_inject:
                    emit(make_koeplay(tomoya_voice_inject[ins.offset], char_id=5))
                    stats["tomoya_koe_injected"] += 1
                    injected_tomoya_offs.add(ins.offset)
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

        # 6. Strip rlBabel select-prep calldll (2, 1, 12) calls
        if ins.kind == "FUNC" and ins.op_type == 2 and ins.op_module == 1 and ins.op_code == 12:
            stats["rlbabel_stripped"] += 1
            continue

        # 7. Remap internal / boundary jump targets symbolically
        if ins.jump_rel_offsets:
            j_labels: List[str] = []
            for t in ins.get_jump_targets():
                if old_div <= t < old_rej:
                    j_labels.append(f"{lbl_prefix}_{t}")
                elif t == old_rej:
                    j_labels.append(rejoin_label)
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

    if injected_tomoya_offs != expected_tomoya_offs:
        missing = sorted(expected_tomoya_offs - injected_tomoya_offs)
        raise RuntimeError(f"SEEN{sid:04d} ({slice_tag}): Failed to inject Tomoya koePlay at offsets {missing}")

    return out, stats, next_kidoku_line


# ---------------------------------------------------------------------------
# Main patcher for one scenario (v2 segmented splicing)
# ---------------------------------------------------------------------------

def patch_scenario(
    sid: int,
    align_cfg: dict,
    vis_cfg: dict,
    steam_raw: bytes,
    old_raw: bytes,
    voice_map: Dict[str, int],
) -> Tuple[bytes, Dict[str, int]]:
    steam_sc = Scenario.parse_raw(steam_raw)
    old_sc = Scenario.parse_raw(old_raw)
    steam_insns = parse_bytecode(steam_sc.bytecode)
    old_insns = parse_bytecode(old_sc.bytecode)

    sd = int(align_cfg["steam_diverge_offset"])
    sr = int(align_cfg["steam_rejoin_offset"])
    od = int(align_cfg["old_diverge_offset"])
    or_ = int(align_cfg["old_rejoin_offset"])
    has_unique_memorial = bool(align_cfg["has_unique_memorial"])
    choices: List[str] = list(align_cfg["recommended_choices"])
    bridges: List[dict] = list(align_cfg.get("mid_scene_bridges") or [])

    tomoya_voice_inject: Dict[int, int] = {
        int(m["old_text_offset"]): int(m["steam_koe_id"])
        for m in align_cfg.get("matched_tomoya_lines") or []
    }

    # Locate exact indices in steam_insns
    idx_by_off = {ins.offset: i for i, ins in enumerate(steam_insns)}
    div_idx = idx_by_off[sd]
    rej_idx = idx_by_off[sr]

    lbl_rejoin = f"L_REJOIN_{sid}"
    lbl_mem_end = f"L_MEM_END_{sid}"

    ext_target_steam: Dict[int, int] = dict(vis_cfg.get("ext_target_steam") or {})
    ext_target_labels: Dict[int, str] = {old_t: f"L_EXT_{sid}_{old_t}" for old_t in ext_target_steam}
    for rej_t in vis_cfg.get("ext_target_rejoin") or []:
        ext_target_labels[int(rej_t)] = lbl_rejoin

    new_insns: List[Instruction] = []
    steam_orig_to_new_idx: Dict[int, int] = {}

    def add_steam_range(
        lo: int,
        hi: int,
        first_label: Optional[str] = None,
        redirect_rejoin_to: Optional[str] = None,
        skip_first_orig_map: bool = False,
    ) -> None:
        for k in range(lo, hi):
            orig = steam_insns[k]
            j_labels: Optional[List[str]] = None
            if redirect_rejoin_to and orig.jump_rel_offsets:
                tgts = orig.get_jump_targets()
                if sr in tgts:
                    assert len(tgts) == 1, f"SEEN{sid:04d} @{orig.offset}: multi-target jump to sr"
                    j_labels = [redirect_rejoin_to]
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
                jump_labels=j_labels,
            )
            if k == lo and first_label:
                copied.label = first_label
            for old_t, st_t in ext_target_steam.items():
                if orig.offset == st_t and copied.label is None:
                    copied.label = f"L_STEAM_{sid}_{st_t}"
            if not (k == lo and skip_first_orig_map):
                steam_orig_to_new_idx[orig.offset] = len(new_insns)
            new_insns.append(copied)

    # 1. Pre-diverge Steam [0 .. div_idx)
    add_steam_range(0, div_idx)

    # 2. Native Steam choice prompt -> intF[1950]
    new_insns.append(make_func_noargs(1, 31, 1))
    new_insns.append(make_select(choices, base_line=900))
    new_insns.append(make_store_to_var(CHOICE_BANK, CHOICE_IDX))
    new_insns.append(make_func_noargs(1, 31, 1))

    if has_unique_memorial:
        # -------------------------------------------------------------------
        # Pattern A: 3-way choice (SEEN0628, 0629, 0630, 0701, 0702, 5007)
        #   Choice 0: Full Steam Memorial Canon [sd .. sr) -> L_REJOIN
        #   Choice 1: Deduplicated Memorial [sc_start .. sc_end) -> restore -> 2005 [od .. or_) -> L_REJOIN
        #   Choice 2: 2005 [od .. or_) -> L_REJOIN
        # -------------------------------------------------------------------
        assert len(choices) == 3, f"SEEN{sid:04d}: expected 3 choices, got {len(choices)}"
        sc_start = int(align_cfg["steam_combined_start_offset"])
        sc_end = int(align_cfg["steam_combined_end_offset"])
        sc_start_idx = idx_by_off[sc_start]
        sc_end_idx = idx_by_off[sc_end]

        lbl_old_start = f"L_OLD_START_{sid}"
        lbl_comb_mem_start = f"L_COMB_MEM_{sid}"
        lbl_trans_to_old = f"L_TRANS_OLD_{sid}"

        # Convert 2005 slice [od .. or_) with Tomoya koePlay injection
        old_converted, stats, _ = convert_2005_slice(
            sid=sid,
            old_sc=old_sc,
            old_insns=old_insns,
            old_div=od,
            old_rej=or_,
            steam_sc=steam_sc,
            voice_map=voice_map,
            ext_target_labels=ext_target_labels,
            rejoin_label=lbl_rejoin,
            tomoya_voice_inject=tomoya_voice_inject,
            slice_tag="main",
        )
        stats["bridge_tomoya_native"] = 0

        # Dispatch after choice prompt
        new_insns.append(make_goto_if_var_eq(CHOICE_BANK, CHOICE_IDX, 2, lbl_old_start))
        if sc_start > sd:
            new_insns.append(make_goto_if_var_eq(CHOICE_BANK, CHOICE_IDX, 1, lbl_comb_mem_start))
            add_steam_range(div_idx, sc_start_idx, redirect_rejoin_to=lbl_mem_end)
            add_steam_range(sc_start_idx, sc_end_idx, first_label=lbl_comb_mem_start, redirect_rejoin_to=lbl_mem_end)
        else:
            add_steam_range(div_idx, sc_end_idx, redirect_rejoin_to=lbl_mem_end)

        if sc_end < sr:
            # Choice 1 exits Memorial right before overlapping tail [sc_end .. sr)
            # Map orig sc_end to this gate so internal jumps targeting sc_end (e.g. SEEN0630 @35717->35769) hit it!
            steam_orig_to_new_idx[sc_end] = len(new_insns)
            new_insns.append(make_goto_if_var_eq(CHOICE_BANK, CHOICE_IDX, 1, lbl_trans_to_old))
            add_steam_range(sc_end_idx, rej_idx, redirect_rejoin_to=lbl_mem_end, skip_first_orig_map=True)

        # End of Memorial block: Choice 0 skips to L_REJOIN; Choice 1 falls through to restore + 2005
        mem_end_gate = make_goto_if_var_eq(CHOICE_BANK, CHOICE_IDX, 0, lbl_rejoin)
        mem_end_gate.label = lbl_mem_end
        new_insns.append(mem_end_gate)

        # Transition from Memorial -> 2005 (Choice 1 only)
        trans_marker = Instruction(-1, "LINE", b"\n\x00\x00", label=lbl_trans_to_old)
        new_insns.append(trans_marker)
        new_insns.extend(make_restore_scene_state(vis_cfg["restore_bg"], vis_cfg["restore_bgm"], clear_sprites=True))

        # 2005 Extra Scene (Choice 1 & Choice 2)
        old_start_marker = Instruction(-1, "LINE", b"\n\x00\x00", label=lbl_old_start)
        new_insns.append(old_start_marker)
        new_insns.extend(old_converted)

    else:
        # -------------------------------------------------------------------
        # Pattern B: 2-way choice with chronological mid-scene Steam voiced bridge (SEEN0814)
        #   Choice 0: Full Steam Memorial Canon [sd .. sr) -> L_REJOIN
        #   Choice 1: 2005 Part 1 [od .. b_old_start) -> Steam voiced bridge [b_st_start .. b_st_end)
        #             -> 2005 Part 2 [b_old_end .. or_) -> L_REJOIN
        # -------------------------------------------------------------------
        assert len(choices) == 2 and len(bridges) == 1, f"SEEN{sid:04d}: expected 2 choices + 1 bridge"
        br = bridges[0]
        b_st_start = int(br["steam_post_cg_start_offset"])
        b_st_end = int(vis_cfg.get("bridge_steam_end_override", br["steam_end_offset"]))
        b_old_start = int(br["old_start_offset"])
        b_old_end = int(br["old_end_offset"])

        b_st_start_idx = idx_by_off[b_st_start]
        b_st_end_idx = idx_by_off[b_st_end]

        lbl_old_p1 = f"L_OLD_P1_{sid}"
        lbl_old_p2 = f"L_OLD_P2_{sid}"
        lbl_bridge_start = f"L_BRIDGE_{sid}"

        # Convert 2005 Part 1 [od .. b_old_start) -> jumps to lbl_bridge_start at end
        p1_converted, stats_p1, next_k = convert_2005_slice(
            sid=sid,
            old_sc=old_sc,
            old_insns=old_insns,
            old_div=od,
            old_rej=b_old_start,
            steam_sc=steam_sc,
            voice_map=voice_map,
            ext_target_labels=ext_target_labels,
            rejoin_label=lbl_bridge_start,
            tomoya_voice_inject=tomoya_voice_inject,
            slice_tag="p1",
        )
        # Convert 2005 Part 2 [b_old_end .. or_) -> jumps to lbl_rejoin at end
        p2_converted, stats_p2, _ = convert_2005_slice(
            sid=sid,
            old_sc=old_sc,
            old_insns=old_insns,
            old_div=b_old_end,
            old_rej=or_,
            steam_sc=steam_sc,
            voice_map=voice_map,
            ext_target_labels=ext_target_labels,
            rejoin_label=lbl_rejoin,
            tomoya_voice_inject=tomoya_voice_inject,
            slice_tag="p2",
            next_kidoku_line=next_k,
        )
        stats = {k: stats_p1[k] + stats_p2[k] for k in stats_p1}
        # Count native Tomoya koePlay IDs played inside the shared Steam bridge
        stats["bridge_tomoya_native"] = sum(
            1 for m in align_cfg.get("matched_tomoya_lines") or []
            if b_old_start <= int(m["old_text_offset"]) < b_old_end
        )

        # Choice 1 jumps to 2005 Part 1 (HCG11)
        new_insns.append(make_goto_if_var_eq(CHOICE_BANK, CHOICE_IDX, 1, lbl_old_p1))

        # Steam pre-bridge [div_idx .. b_st_start_idx) (Choice 0 only)
        add_steam_range(div_idx, b_st_start_idx, redirect_rejoin_to=lbl_mem_end)

        # Shared Steam voiced middle bridge [b_st_start_idx .. b_st_end_idx) (Choice 0 & Choice 1!)
        add_steam_range(b_st_start_idx, b_st_end_idx, first_label=lbl_bridge_start, redirect_rejoin_to=lbl_mem_end)

        # At b_st_end: Choice 1 exits bridge right before KURO fade -> 2005 Part 2 (HCG10)
        steam_orig_to_new_idx[b_st_end] = len(new_insns)
        new_insns.append(make_goto_if_var_eq(CHOICE_BANK, CHOICE_IDX, 1, lbl_old_p2))

        # Steam post-bridge [b_st_end_idx .. rej_idx) (Choice 0 only)
        add_steam_range(b_st_end_idx, rej_idx, redirect_rejoin_to=lbl_mem_end, skip_first_orig_map=True)

        # Choice 0 jumps over 2005 blocks to L_REJOIN
        mem_end_goto = make_goto(lbl_rejoin)
        mem_end_goto.label = lbl_mem_end
        new_insns.append(mem_end_goto)

        # 2005 Part 1 (HCG11) -> jump into Steam voiced middle bridge
        p1_marker = Instruction(-1, "LINE", b"\n\x00\x00", label=lbl_old_p1)
        new_insns.append(p1_marker)
        new_insns.extend(p1_converted)
        new_insns.append(make_goto(lbl_bridge_start))

        # 2005 Part 2 (HCG10) -> fall through (or jump over stubs) to L_REJOIN
        p2_marker = Instruction(-1, "LINE", b"\n\x00\x00", label=lbl_old_p2)
        new_insns.append(p2_marker)
        new_insns.extend(p2_converted)

    # Optional external target stubs (SEEN0629 early leave, SEEN0814 refuse choice)
    if ext_target_steam:
        new_insns.append(make_goto(lbl_rejoin))
        for old_t, st_t in ext_target_steam.items():
            stub_lbl = ext_target_labels[old_t]
            stub_marker = Instruction(-1, "LINE", b"\n\x00\x00", label=stub_lbl)
            new_insns.append(stub_marker)
            new_insns.extend(make_restore_scene_state(bg_name=None, bgm_name=None, clear_sprites=True))
            new_insns.append(make_goto(f"L_STEAM_{sid}_{st_t}"))

    # L_REJOIN + Steam post-rejoin [rej_idx .. end)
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

    # Verify ZERO calldll (2, 1, 12) and ZERO strS[1900..1920] remain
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
    stats["choices_count"] = len(choices)
    return repacked, stats


def main() -> None:
    print("Loading vanilla Steam Seen.txt, 2005 Seen.txt, voice_id_map.json, and v2_alignment.json...")
    arc_steam = SeenArchive.from_file(STEAM_SEEN)
    arc_old = SeenArchive.from_file(OLD_SEEN)
    voice_map: Dict[str, int] = json.loads(VOICE_MAP_PATH.read_text(encoding="utf-8"))
    v2_align = json.loads(V2_ALIGNMENT_PATH.read_text(encoding="utf-8"))
    scripts_cfg: Dict[str, dict] = v2_align["scripts"]
    print(
        f"  Steam scenarios: {len(arc_steam.scenarios)}, 2005 scenarios: {len(arc_old.scenarios)}, "
        f"voice_map entries: {len(voice_map)}, v2 scripts: {len(scripts_cfg)}"
    )

    out_scenarios = dict(arc_steam.scenarios)
    total_tomoya_injected = 0
    total_tomoya_bridge = 0
    for sc_name in sorted(scripts_cfg.keys()):
        align_cfg = scripts_cfg[sc_name]
        sid = int(align_cfg["sid"])
        vis_cfg = SCENE_VISUAL_CONFIGS[sid]
        print(f"Patching {sc_name} (v2)...")
        repacked, stats = patch_scenario(
            sid, align_cfg, vis_cfg, arc_steam.scenarios[sid], arc_old.scenarios[sid], voice_map
        )
        out_scenarios[sid] = repacked
        total_tomoya_injected += stats["tomoya_koe_injected"]
        total_tomoya_bridge += stats["bridge_tomoya_native"]
        print(
            f"  {sc_name} OK: {stats['orig_bytes']}B -> {stats['new_bytes']}B, "
            f"{stats['choices_count']} choices, +{stats['lines']} 2005 lines, "
            f"{stats['koe_remapped']} 2005 koePlay remapped, "
            f"{stats['tomoya_koe_injected']} Tomoya koePlay injected, "
            f"{stats['bridge_tomoya_native']} bridge Tomoya native, "
            f"{stats['selects_converted']} selects, {stats['rlbabel_stripped']} rlBabel stripped, "
            f"kidoku={stats['kidoku_count']}"
        )

    print(f"Writing all {len(out_scenarios)} scenarios to {STAGE_SEEN}...")
    out_arc = SeenArchive(out_scenarios)
    out_arc.write(STAGE_SEEN)

    # Full archive reload & sanity check
    reloaded = SeenArchive.from_file(STAGE_SEEN)
    assert len(reloaded.scenarios) == 183, f"Expected 183 scenarios, got {len(reloaded.scenarios)}"
    for sc_name in sorted(scripts_cfg.keys()):
        sid = int(scripts_cfg[sc_name]["sid"])
        sc = Scenario.parse_raw(reloaded.scenarios[sid])
        insns = parse_bytecode(sc.bytecode)
        errs = validate_instructions(sc, insns)
        assert not errs, f"Reload validation failed on {sc_name}: {errs[:3]}"
    print(
        f"SUCCESS! v2 {STAGE_SEEN} written ({STAGE_SEEN.stat().st_size:,} bytes) and verified across "
        f"all 7 patched scenarios + 183 archive slots "
        f"(Tomoya voices: {total_tomoya_injected} injected + {total_tomoya_bridge} native bridge = "
        f"{total_tomoya_injected + total_tomoya_bridge} matched)."
    )


if __name__ == "__main__":
    main()
