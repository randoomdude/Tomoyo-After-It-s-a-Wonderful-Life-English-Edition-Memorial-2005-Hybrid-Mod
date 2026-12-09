#!/usr/bin/env python3
"""
v2 Alignment Analyzer: Vanilla Steam Seen.txt vs 2005 PC (+ Doki EN) Seen.txt.

Aligns all 7 story scripts (SEEN0628, SEEN0629, SEEN0630, SEEN0701, SEEN0702,
SEEN0814, SEEN5007) using shared koePlay IDs, CG/BG/sprite/BGM transitions,
and dialogue text matching to produce research/v2_alignment.json.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

RESEARCH_DIR = Path(__file__).resolve().parent
REPO_ROOT = RESEARCH_DIR.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(RESEARCH_DIR))
import paths  # noqa: E402
import disasm  # noqa: E402

VANILLA_STEAM_SEEN = paths.vanilla_steam_file("Seen.txt")
PC2005_SEEN = paths.PC2005_DIR / "Seen.txt"
SCENE_MAP_PATH = RESEARCH_DIR / "scene_map.json"
OUT_JSON_PATH = RESEARCH_DIR / "v2_alignment.json"

TARGET_SIDS = [628, 629, 630, 701, 702, 814, 5007]


@dataclass
class DialogueLine:
    index: int
    offset: int          # Bytecode offset of this line's start (first LINE/KIDOKU/CG/BGM/KOE/AT/rlBabel)
    text_offset: int     # Bytecode offset of the TEXT/RAWTEXT or strcpy($12[1900]) instruction
    end_offset: int      # Bytecode offset after pause (0,3,17) or text
    speaker: str
    raw_text: str
    clean_text: str
    norm_text: str
    koe_id: Optional[int] = None
    char_id: Optional[int] = None
    koe_offset: Optional[int] = None
    cgs_before: List[Tuple[int, str, str]] = field(default_factory=list)
    bgms_before: List[Tuple[int, str, Any]] = field(default_factory=list)
    wavs_before: List[Tuple[int, str, Any]] = field(default_factory=list)


class QuoteAwareRLParser(disasm.RLParser):
    """RLParser that respects quotes and backslash-escaped quotes in TEXT/RAWTEXT."""

    def _scan_quoted(self, pos: int) -> int:
        c = self.code
        assert c[pos] == 0x22
        np = pos + 1
        while np < self.n:
            ch = c[np]
            if ch == 0x5C and np + 1 < self.n and c[np + 1] == 0x22:
                np += 2
                continue
            if ch == 0x22:
                np += 1
                break
            if (0x81 <= ch <= 0x9F) or (0xE0 <= ch <= 0xFC):
                np += 2
            else:
                np += 1
        return np

    def parse_all(self, max_insns=None):
        c = self.code
        p = 0
        insns = []
        while p < self.n:
            if max_insns and len(insns) >= max_insns:
                break
            start = p
            b = c[p]
            if b in (0x0A, 0x21, 0x2C, 0x00, 0x24, 0x40, 0x23):
                if b == 0x23:
                    ftype, mod, op, argc, ov = disasm.struct.unpack_from("<BBHHB", c, p + 1)
                    p += 8
                    args = None
                    extra = None
                    if ftype == 0 and mod == 1 and op in (0, 5):
                        target = disasm.struct.unpack_from("<I", c, p)[0]
                        p += 4
                        extra = ("TARGET", target)
                    else:
                        if p < self.n and c[p] in (0x28, 0x7B):
                            args, p = self.read_arglist(p)
                        if ftype == 0 and mod == 1 and op in (1, 2, 6, 7):
                            target = disasm.struct.unpack_from("<I", c, p)[0]
                            p += 4
                            extra = ("TARGET", target)
                        elif ftype == 0 and mod == 1 and op in (3, 8):
                            assert c[p] == 0x7B
                            p += 1
                            targets = list(disasm.struct.unpack_from(f"<{argc}I", c, p))
                            p += argc * 4
                            assert c[p] == 0x7D
                            p += 1
                            extra = ("TARGETS", targets)
                        elif ftype == 0 and mod == 1 and op in (4, 9):
                            assert c[p] == 0x7B
                            p += 1
                            cases = []
                            for _ in range(argc):
                                assert c[p] == 0x28
                                if c[p + 1] == 0x29:
                                    val = "default"
                                    p += 2
                                else:
                                    val, p = self.read_expr(p + 1)
                                    assert c[p] == 0x29
                                    p += 1
                                tgt = disasm.struct.unpack_from("<I", c, p)[0]
                                p += 4
                                cases.append((val, tgt))
                            assert c[p] == 0x7D
                            p += 1
                            extra = ("CASES", cases)
                    insns.append((start, p, "CALL", (ftype, mod, op, argc, ov, args, extra)))
                elif b == 0x0A:
                    line = disasm.struct.unpack_from("<H", c, p + 1)[0]
                    p += 3
                    insns.append((start, p, "LINE", line))
                elif b == 0x21:
                    kid = disasm.struct.unpack_from("<H", c, p + 1)[0]
                    p += 3
                    insns.append((start, p, "KIDOKU", kid))
                elif b == 0x2C:
                    p += 1
                    insns.append((start, p, "COMMA", None))
                elif b == 0x00:
                    p += 1
                    insns.append((start, p, "NULL", None))
                elif b == 0x24:
                    expr, p = self.read_expr(p)
                    insns.append((start, p, "ASSIGN", expr))
                elif b == 0x40:
                    tag = c[p + 1 : p + 3]
                    p += 3
                    insns.append((start, p, "AT", tag.hex()))
            elif b == 0x22:
                np = self._scan_quoted(p)
                txt = c[p:np].decode("cp932", errors="replace")
                p = np
                insns.append((start, p, "TEXT", txt))
            else:
                np = p
                while np < self.n:
                    ch = c[np]
                    if ch == 0x22:
                        np = self._scan_quoted(np)
                        continue
                    if ch in (0x0A, 0x21, 0x23, 0x24, 0x40, 0x00):
                        break
                    if (0x81 <= ch <= 0x9F) or (0xE0 <= ch <= 0xFC):
                        np += 2
                    else:
                        np += 1
                if np == p:
                    raise ValueError(f"Unknown byte {b:#x} at {p:#x}")
                txt = c[p:np].decode("cp932", errors="replace")
                p = np
                insns.append((start, p, "RAWTEXT", txt))
        return insns


def clean_steam_text(raw: str) -> Tuple[str, str]:
    m = re.match(r'^【"([^"]*)"】"(.*)"$', raw, re.DOTALL)
    if m:
        return m.group(1), m.group(2).replace('\\"', '"').strip()
    body = raw.strip()
    if body.startswith('"') and body.endswith('"') and len(body) >= 2:
        body = body[1:-1]
    return "", body.replace('\\"', '"').strip()


def clean_2005_text(raw: str) -> Tuple[str, str]:
    s = raw
    if s.startswith('"') and s.endswith('"') and len(s) >= 2:
        s = s[1:-1]
    speaker = ""
    m = re.match(r'^\x01([^\x02]*)\x02(.*)$', s, re.DOTALL)
    if m:
        speaker = m.group(1).strip()
        s = m.group(2)
    s = s.replace('\x08', '"')
    s = re.sub(r'[\x00-\x1f]', ' ', s)
    s = re.sub(r'\s+', ' ', s).strip()
    return speaker, s


def norm_for_match(speaker: str, text: str) -> str:
    s = f"{speaker}: {text}" if speaker else text
    s = re.sub(r'[^a-z0-9\s]', ' ', s.lower())
    return re.sub(r'\s+', ' ', s).strip()


def parse_script_lines(seen_data: bytes, entries: Dict[int, Tuple[int, int]], sid: int, is_2005: bool):
    hdr, code = disasm.decrypt_scenario(seen_data, *entries[sid])
    insns = QuoteAwareRLParser(code).parse_all()
    lines: List[DialogueLine] = []
    all_events: List[Dict[str, Any]] = []

    pending_start: Optional[int] = None
    pending_koe: Optional[Tuple[int, int, int]] = None
    pending_cgs: List[Tuple[int, str, str]] = []
    pending_bgms: List[Tuple[int, str, Any]] = []
    pending_wavs: List[Tuple[int, str, Any]] = []

    def mark_start(off: int):
        nonlocal pending_start
        if pending_start is None:
            pending_start = off

    for idx, (st, en, kind, val) in enumerate(insns):
        if kind in ("LINE", "KIDOKU", "AT"):
            mark_start(st)
            continue

        if kind in ("TEXT", "RAWTEXT") and not is_2005:
            mark_start(st)
            speaker, clean = clean_steam_text(val)
            end_off = en
            if idx + 1 < len(insns) and insns[idx + 1][2] == "CALL":
                cval = insns[idx + 1][3]
                if (cval[0], cval[1], cval[2]) == (0, 3, 17):
                    end_off = insns[idx + 1][1]
            lines.append(
                DialogueLine(
                    index=len(lines),
                    offset=pending_start if pending_start is not None else st,
                    text_offset=st,
                    end_offset=end_off,
                    speaker=speaker,
                    raw_text=val,
                    clean_text=clean,
                    norm_text=norm_for_match(speaker, clean),
                    koe_id=pending_koe[1] if pending_koe else None,
                    char_id=pending_koe[2] if pending_koe else None,
                    koe_offset=pending_koe[0] if pending_koe else None,
                    cgs_before=list(pending_cgs),
                    bgms_before=list(pending_bgms),
                    wavs_before=list(pending_wavs),
                )
            )
            pending_start = None
            pending_koe = None
            pending_cgs.clear()
            pending_bgms.clear()
            pending_wavs.clear()
            continue

        if kind == "CALL":
            ftype, mod, op, argc, ov, args, extra = val
            if ftype == 1 and mod == 23 and op == 0 and args and len(args) >= 2:
                try:
                    kid, cid = int(args[0]), int(args[1])
                except (ValueError, TypeError):
                    kid, cid = None, None
                if kid is not None:
                    mark_start(st)
                    pending_koe = (st, kid, cid)
                    all_events.append({"offset": st, "type": "KOE", "koe_id": kid, "char_id": cid})
                continue

            if is_2005 and ftype == 1 and mod == 10 and op == 100:
                mark_start(st)
                continue

            if ftype == 1 and mod == 10 and op == 0 and args and len(args) >= 2:
                dst, src = str(args[0]), str(args[1])
                if is_2005 and "$12[1900]" in dst:
                    mark_start(st)
                    speaker, clean = clean_2005_text(src)
                    end_off = en
                    for look in range(idx + 1, min(idx + 4, len(insns))):
                        lk, lv = insns[look][2], insns[look][3]
                        if lk == "CALL" and (lv[0], lv[1], lv[2]) == (0, 3, 17):
                            end_off = insns[look][1]
                            break
                    lines.append(
                        DialogueLine(
                            index=len(lines),
                            offset=pending_start if pending_start is not None else st,
                            text_offset=st,
                            end_offset=end_off,
                            speaker=speaker,
                            raw_text=src,
                            clean_text=clean,
                            norm_text=norm_for_match(speaker, clean),
                            koe_id=pending_koe[1] if pending_koe else None,
                            char_id=pending_koe[2] if pending_koe else None,
                            koe_offset=pending_koe[0] if pending_koe else None,
                            cgs_before=list(pending_cgs),
                            bgms_before=list(pending_bgms),
                            wavs_before=list(pending_wavs),
                        )
                    )
                    pending_start = None
                    pending_koe = None
                    pending_cgs.clear()
                    pending_bgms.clear()
                    pending_wavs.clear()
                    continue
                elif "$12[19" not in dst:
                    mark_start(st)
                    val_clean = src.strip('"')
                    pending_cgs.append((st, dst, val_clean))
                    all_events.append({"offset": st, "type": "STR", "reg": dst, "val": val_clean})
                    continue

            if ftype == 1 and mod == 20:
                mark_start(st)
                pending_bgms.append((st, f"BGM_{op}", args))
                all_events.append({"offset": st, "type": f"BGM_{op}", "args": args})
                continue

            if ftype == 1 and mod == 21:
                mark_start(st)
                pending_wavs.append((st, f"WAV_{op}", args))
                all_events.append({"offset": st, "type": f"WAV_{op}", "args": args})
                continue

            if ftype == 0 and mod == 2:
                all_events.append({"offset": st, "type": "SELECT", "args": args})
                pending_start = None
                continue

            if ftype == 0 and mod == 1:
                all_events.append({"offset": st, "end": en, "type": f"FLOW_{op}", "args": args, "extra": extra})
                if op not in (11, 12):  # farcall(9050/9053) is part of the CG/sprite transition block
                    pending_start = None
                continue

        if kind == "ASSIGN":
            mark_start(st)

    return hdr, code, insns, lines, all_events


# Verified per-script v2 alignment specifications (line-index & bytecode-offset anchored):
# Each entry specifies:
#   s_div_idx / o_div_idx : first line index INSIDE the diverged block (shared lead-in is < idx)
#   s_rej_idx / o_rej_idx : first line index IN the shared ending (rejoin point; >= idx plays in Steam)
#   s_comb_start_idx / s_comb_end_idx : Steam slice [start..end) for Choice 1 (Combined)
#   bridges : list of mid-scene shared bridges (Steam [s_lo..s_hi) <-> 2005 [o_lo..o_hi))
#   tomoya_pairs : verified (o_idx, s_idx) pairs inside 2005-only segments
#   choices : recommended choice labels and structure
V2_SPECS: Dict[int, Dict[str, Any]] = {
    628: {
        "s_div_idx": 63,   # After S[62] "You worry too much." (702890150)
        "o_div_idx": 62,   # After O[61] "You worry too much."
        "s_rej_idx": 191,  # S[191] "Pervert..." (62900475, CGTM36)
        "o_rej_idx": 262,  # O[262] "You pervert..." (62900475, CGTM36)
        "s_comb_start_idx": 68,  # Skip S[63..67] (62900138/62900140) so Choice 1 plays them once in 2005
        "s_comb_end_idx": 191,
        "bridges": [],
        "tomoya_pairs": [
            (66, 65),  # "I'm not gonna force you. But really, I'm fine with how you are." -> 702890160
        ],
        "has_unique_memorial": True,
        "choices": [
            "Memorial Canon (Voiced)",
            "Combined (Memorial + 2005 H-Scene)",
            "2005 Extra Scene",
        ],
        "notes": "Tightened rejoin by 4 lines (S[191..194] / O[262..265], including koe=62900475) so the shared ending plays once in Steam. Choice 1 starts Memorial at S[68] (CGTM24) to avoid replaying 62900138/62900140 before 2005's HCG01.",
    },
    629: {
        "s_div_idx": 83,   # After S[82] "That didn't come out quite right." (63000124)
        "o_div_idx": 60,   # After O[59] "It came out wrong." (63000124)
        "s_rej_idx": 149,  # S[149] "Can I connect it to the TV?" (63000506)
        "o_rej_idx": 492,  # O[492] "Can I connect it to the TV?" (63000506)
        "s_comb_start_idx": 83,
        "s_comb_end_idx": 139,  # Stop before S[139] Takafumi / HCG4A so 63000894..63000869 play once in 2005
        "bridges": [],
        "tomoya_pairs": [
            (298, 150),  # "Yeah. In front." -> 702990440 (HCG04A branch)
            (300, 152),  # "And the games?" -> 702990450 (HCG04A branch)
            (302, 154),  # "Well, I do get fired up by the competitive aspect." -> 702990460
            (303, 155),  # "Are you playing too, Tomoyo?" -> 702990470
            (314, 157),  # "Eh?!" -> 702990480 (HCG04A branch)
        ],
        "has_unique_memorial": True,
        "choices": [
            "Memorial Canon (Voiced)",
            "Combined (Memorial + 2005 H-Scenes)",
            "2005 Extra Scene",
        ],
        "notes": "Tightened diverge after S[82]/O[59] (63000124 plays once in lead-in) and tightened rejoin to exact start of S[149]/O[492] (63000506 + 16 shared closing lines). Choice 1 stops Memorial at S[138] before HCG4A so Takafumi's entrance plays once. (Note: 63000506/63000510 also appear in 2005's mutually-exclusive HCG04A branch O[297..317], which jumps past O[492..507] to 89974, so they never replay at runtime.)",
    },
    630: {
        "s_div_idx": 73,   # After S[72] (S[66..72] 703090130..70100100 are shared lead-in)
        "o_div_idx": 43,   # After O[42] (O[36..42] are shared lead-in)
        "s_rej_idx": 261,  # S[261] "Don't come in like that." (703090660)
        "o_rej_idx": 243,  # O[243] "Don't come in like that!"
        "s_comb_start_idx": 73,
        "s_comb_end_idx": 255,  # Stop before S[255] Takafumi (70100378) & HCG4B
        "bridges": [],
        "tomoya_pairs": [
            (241, 259),  # "I thought Tomoyo locked the door earlier..." -> 703090650
        ],
        "has_unique_memorial": True,
        "choices": [
            "Memorial Canon (Voiced)",
            "Combined (Memorial + 2005 H-Scene)",
            "2005 Extra Scene",
        ],
        "notes": "Tightened diverge by 7 lines (S[66..72] / O[36..42], including 703090130, 70100093..100, 703090140) into the shared lead-in. Tightened rejoin to exact instruction boundary S[261]/O[243]. Choice 1 stops Memorial at S[254] before HCG4B so 70100378/70100390 are not duplicated.",
    },
    701: {
        "s_div_idx": 26,   # After S[25] (70200077)
        "o_div_idx": 26,   # After O[25] (70200077)
        "s_rej_idx": 238,  # S[238] "That nothing happened..." (70200321)
        "o_rej_idx": 214,  # O[214] "Pretend like nothing happened..." (70200321)
        "s_comb_start_idx": 26,
        "s_comb_end_idx": 238,
        "bridges": [],
        "tomoya_pairs": [],
        "has_unique_memorial": True,
        "choices": [
            "Memorial Canon (Voiced)",
            "Combined (Memorial + 2005 H-Scene)",
            "2005 Extra Scene",
        ],
        "notes": "Tightened diverge after S[25]/O[25] (70200077 plays once in lead-in) and tightened rejoin by 6 lines to S[238]/O[214] (70200321..710190730 play once in Steam's voiced ending).",
    },
    702: {
        "s_div_idx": 27,   # After S[26] "You have lewd eyes." (70300065)
        "o_div_idx": 27,   # After O[26] "Your eyes are perverted." (70300065)
        "s_rej_idx": 166,  # S[166] "Takafumi, lose your memory..." (70300406)
        "o_rej_idx": 246,  # O[246] "Takafumi, forget everything..." (70300406)
        "s_comb_start_idx": 27,
        "s_comb_end_idx": 144,  # Stop before S[144] closet discovery so 70300379..70300403 play once in 2005
        "bridges": [],
        "tomoya_pairs": [
            (223, 145),  # "What's wrong?" -> 710290390
            (225, 147),  # "In the closet?" -> 710290400
            (229, 151),  # "Eh? Is it a mouse or something?" -> 710290410
            (235, 157),  # "Are you cutting ties with him?" -> 710290420
            (237, 159),  # "At least put on some clothes..." -> 710290430
            (239, 161),  # "Oh, really...?" -> 710290440
        ],
        "has_unique_memorial": True,
        "choices": [
            "Memorial Canon (Voiced)",
            "Combined (Memorial + 2005 H-Scene)",
            "2005 Extra Scene",
        ],
        "notes": "Tightened diverge by 4 lines (S[23..26] / O[23..26], including 70300060, 710290020, 70300065) and tightened rejoin by 19+ lines to S[166]/O[246] (70300406..70300441+ shared ending). Choice 1 stops Memorial at S[143] before closet discovery and voices O[223..239] with Tomoya's Steam koePlay IDs.",
    },
    814: {
        "s_div_idx": 59,   # After S[58] "Tomoya, you're always such a pervert..." (81400113)
        "o_div_idx": 59,   # After O[58] "Tomoya, you're a pervert as usual..." (81400113)
        "s_rej_idx": 110,  # S[110] "That night, Kanako disappeared." (KURO, WAV_105)
        "o_rej_idx": 390,  # O[390] "That night, Kanako disappeared." (KURO, WAV_105)
        "s_comb_start_idx": None,  # No separate non-shared Memorial scene outside the bridge
        "s_comb_end_idx": None,
        "bridges": [
            {
                "id": "middle_bridge",
                "s_lo_idx": 63,   # S[63] "It embarasses me, so forget about that..." (81400463)
                "s_hi_idx": 107,  # exclusive: ends after S[106] "What's the matter?..." (81400552)
                "o_lo_idx": 255,  # O[255] "It's embarrassing, so let's forget..." (81400463)
                "o_hi_idx": 301,  # exclusive: ends after O[300] "What's wrong?..." (81400552)
                "s_use_text_offset_start": True,  # O[254] already set BG024 + CGTM37; start at S[63].text_offset (12080) or S[63].offset (10986)
            }
        ],
        "tomoya_pairs": [
            (258, 66),  # "No, but this is..." -> 721490150 (also in voiced bridge)
            (260, 68),  # "This doesn't have anything to do with..." -> 721490160
            (271, 78),  # "I also... have faith" -> 721490170
            (274, 81),  # "I'm telling you they're different issues..." -> 721490180
            (276, 83),  # "It's not about winning or losing." -> 721490190
            (279, 86),  # "Do what you like..." -> 721490200
            (283, 90),  # "Did she do something rude again?" -> 721490210
            (287, 94),  # "Hng... argh!" -> 721490220
        ],
        "has_unique_memorial": False,
        "choices": [
            "Memorial Canon (Voiced)",
            "Combined (2005 H-Scenes + Voiced Bridge)",
        ],
        "notes": "Steam has no unique replacement scene outside the 44-line shared middle bridge S[63..106] (only 4-line and 3-line skip transitions). Choice 1 weaves chronologically: 2005 HCG11 (O[59..254]) -> Steam voiced bridge (S[63..106]) -> 2005 HCG10 (O[301..389]) -> rejoin Steam S[110]. 2 choices only (no redundant Choice 2).",
    },
    5007: {
        "s_div_idx": 290,  # S[290] "You may not remember..." (500750484, CGTM10P)
        "o_div_idx": 259,  # O[259] "You... may not remember, but..." (500700396)
        "s_rej_idx": 319,  # S[319] "The two of us go back to sleep..." (KURO->CG23, BGM11)
        "o_rej_idx": 472,  # O[472] "Tomoyo and I move closer together." (CG18)
        "s_comb_start_idx": 290,
        "s_comb_end_idx": 319,
        "bridges": [],
        "tomoya_pairs": [],
        "has_unique_memorial": True,
        "choices": [
            "Memorial Canon (Voiced)",
            "Combined (Memorial + 2005 H-Scene)",
            "2005 Extra Scene",
        ],
        "notes": "Tightened diverge to exact start of S[290]/O[259] (fixing mid-line v1 offset) and tightened rejoin by 77 lines to S[319]/O[472] (KURO->CG23, BGM11) so the entire 77-line shared ending + Tomo CG39 + credits play once in Steam's voiced script.",
    },
}


def collect_events_in_range(events: List[Dict[str, Any]], lo: int, hi: int) -> Dict[str, Any]:
    cgs, bgms, wavs = [], [], []
    for ev in events:
        if lo <= ev["offset"] < hi:
            if ev["type"] == "STR":
                cgs.append({"offset": ev["offset"], "reg": ev["reg"], "val": ev["val"]})
            elif ev["type"].startswith("BGM_"):
                bgms.append({"offset": ev["offset"], "op": ev["type"], "args": ev["args"]})
            elif ev["type"].startswith("WAV_"):
                wavs.append({"offset": ev["offset"], "op": ev["type"], "args": ev["args"]})
    return {"cgs": cgs, "bgms": bgms, "wavs": wavs}


def build_v2_alignment() -> Dict[str, Any]:
    steam_data, steam_entries = disasm.read_seen_index(str(VANILLA_STEAM_SEEN))
    old_data, old_entries = disasm.read_seen_index(str(PC2005_SEEN))
    scene_map = json.loads(SCENE_MAP_PATH.read_text(encoding="utf-8"))

    result: Dict[str, Any] = {
        "version": 2,
        "sources": {
            "vanilla_steam_seen": "<Steam>/_vanilla_backup/Seen.txt",
            "pc2005_seen": "<2005>/Seen.txt",
        },
        "scripts": {},
    }

    for sid in TARGET_SIDS:
        key = f"SEEN{sid:04d}"
        spec = V2_SPECS[sid]
        v1 = scene_map["scripts"][key][0]
        _, c1, _, l1, ev1 = parse_script_lines(steam_data, steam_entries, sid, False)
        _, c2, _, l2, ev2 = parse_script_lines(old_data, old_entries, sid, True)

        s_div = l1[spec["s_div_idx"]].offset
        o_div = l2[spec["o_div_idx"]].offset
        s_rej = l1[spec["s_rej_idx"]].offset
        o_rej = l2[spec["o_rej_idx"]].offset

        s_comb_start = l1[spec["s_comb_start_idx"]].offset if spec["s_comb_start_idx"] is not None else None
        s_comb_end = l1[spec["s_comb_end_idx"]].offset if spec["s_comb_end_idx"] is not None else None

        # Bridges
        bridges_out = []
        bridge_s_koe: Set[int] = set()
        for br in spec["bridges"]:
            s_lo_line = l1[br["s_lo_idx"]]
            s_hi_off = l1[br["s_hi_idx"]].offset
            o_lo_off = l2[br["o_lo_idx"]].offset
            o_hi_off = l2[br["o_hi_idx"]].offset

            s_start_off = s_lo_line.koe_offset or s_lo_line.text_offset if br.get("s_use_text_offset_start") else s_lo_line.offset
            # Note: in Steam, LINE/KIDOKU/AT precede koePlay; if s_use_text_offset_start, start at S[63]'s LINE/AT/koePlay (after CG setup)
            # Let's grab the transition context before s_lo_line.offset .. s_hi_off
            s_ctx = collect_events_in_range(ev1, s_lo_line.offset, s_hi_off)
            o_ctx = collect_events_in_range(ev2, o_lo_off, o_hi_off)

            s_slice = [l for l in l1 if br["s_lo_idx"] <= l.index < br["s_hi_idx"]]
            o_slice = [l for l in l2 if br["o_lo_idx"] <= l.index < br["o_hi_idx"]]
            s_koe_list = [l.koe_id for l in s_slice if l.koe_id is not None]
            o_koe_list = [l.koe_id for l in o_slice if l.koe_id is not None]
            bridge_s_koe.update(s_koe_list)

            bridges_out.append({
                "id": br["id"],
                "steam_start_offset": s_lo_line.offset,
                "steam_post_cg_start_offset": s_start_off,
                "steam_end_offset": s_hi_off,
                "old_start_offset": o_lo_off,
                "old_end_offset": o_hi_off,
                "steam_line_count": len(s_slice),
                "old_line_count": len(o_slice),
                "steam_koe_ids": s_koe_list,
                "old_koe_ids": o_koe_list,
                "steam_transitions": s_ctx,
                "old_transitions": o_ctx,
                "steam_first_line": f"{s_slice[0].speaker}: {s_slice[0].clean_text}" if s_slice else "",
                "steam_last_line": f"{s_slice[-1].speaker}: {s_slice[-1].clean_text}" if s_slice else "",
            })

        # Matched Tomoya lines inside 2005-only segment
        tomoya_out = []
        for o_idx, s_idx in spec["tomoya_pairs"]:
            ol = l2[o_idx]
            sl = l1[s_idx]
            assert o_div <= ol.offset < o_rej, f"{key}: O[{o_idx}]@{ol.offset} outside [{o_div}..{o_rej})"
            assert sl.speaker == "Tomoya" and sl.koe_id is not None, f"{key}: S[{s_idx}] not voiced Tomoya"
            tomoya_out.append({
                "old_offset": ol.offset,
                "old_text_offset": ol.text_offset,
                "old_line_index": ol.index,
                "old_text": ol.clean_text,
                "steam_koe_id": sl.koe_id,
                "steam_offset": sl.offset,
                "steam_line_index": sl.index,
                "steam_text": sl.clean_text,
            })

        # Verify zero duplicated koe_ids in Choice 1 (Combined)
        c1_koe_ids: List[int] = []
        if s_comb_start is not None and s_comb_end is not None:
            c1_koe_ids.extend(l.koe_id for l in l1 if s_comb_start <= l.offset < s_comb_end and l.koe_id is not None)
            c1_koe_ids.extend(l.koe_id for l in l2 if o_div <= l.offset < o_rej and l.koe_id is not None)
        else:
            # SEEN0814: 2005[o_div..br.o_lo] + Steam[br.s_lo..br.s_hi] + 2005[br.o_hi..o_rej]
            br0 = bridges_out[0]
            c1_koe_ids.extend(l.koe_id for l in l2 if o_div <= l.offset < br0["old_start_offset"] and l.koe_id is not None)
            c1_koe_ids.extend(br0["steam_koe_ids"])
            c1_koe_ids.extend(l.koe_id for l in l2 if br0["old_end_offset"] <= l.offset < o_rej and l.koe_id is not None)

        # Also check overlap with shared lead-in [0..s_div) and shared ending [s_rej..EOF)
        lead_koe = {l.koe_id for l in l1 if l.offset < s_div and l.koe_id is not None}
        end_koe = {l.koe_id for l in l1 if l.offset >= s_rej and l.koe_id is not None}

        # Note: 2005's own internal SELECT branches (e.g., SEEN0629 HCG04A vs HCG04B) may reuse a koe_id in mutually exclusive branches,
        # so we check: (a) Memorial Choice 1 slice vs 2005 Choice 1 slice, and (b) Choice 1 vs shared lead-in/ending!
        if s_comb_start is not None and s_comb_end is not None:
            mem_koe = {l.koe_id for l in l1 if s_comb_start <= l.offset < s_comb_end and l.koe_id is not None}
            old_koe = {l.koe_id for l in l2 if o_div <= l.offset < o_rej and l.koe_id is not None}
            cross_dup = sorted(mem_koe & old_koe)
        else:
            mem_koe = bridge_s_koe
            br0 = bridges_out[0]
            old_koe = {
                l.koe_id
                for l in l2
                if ((o_div <= l.offset < br0["old_start_offset"]) or (br0["old_end_offset"] <= l.offset < o_rej))
                and l.koe_id is not None
            }
            cross_dup = sorted(mem_koe & old_koe)

        lead_dup = sorted((mem_koe | old_koe) & lead_koe)
        end_dup = sorted((mem_koe | old_koe) & end_koe)

        # Count shared lines saved vs v1
        v1_s_lines = sum(1 for l in l1 if v1["steam_diverge_offset"] <= l.offset < v1["steam_rejoin_offset"])
        v2_s_lines = sum(1 for l in l1 if s_div <= l.offset < s_rej)
        v1_o_lines = sum(1 for l in l2 if v1["old_diverge_offset"] <= l.offset < v1["old_rejoin_offset"])
        v2_o_lines = sum(1 for l in l2 if o_div <= l.offset < o_rej)

        result["scripts"][key] = {
            "sid": sid,
            "v1_offsets": {
                "steam_diverge_offset": v1["steam_diverge_offset"],
                "steam_rejoin_offset": v1["steam_rejoin_offset"],
                "old_diverge_offset": v1["old_diverge_offset"],
                "old_rejoin_offset": v1["old_rejoin_offset"],
                "steam_line_count": v1_s_lines,
                "old_line_count": v1_o_lines,
            },
            "steam_diverge_offset": s_div,
            "steam_rejoin_offset": s_rej,
            "old_diverge_offset": o_div,
            "old_rejoin_offset": o_rej,
            "steam_combined_start_offset": s_comb_start,
            "steam_combined_end_offset": s_comb_end,
            "steam_line_count": v2_s_lines,
            "old_line_count": v2_o_lines,
            "steam_pre_context": [f"{l.speaker}: {l.clean_text}" if l.speaker else l.clean_text for l in l1[max(0, spec["s_div_idx"] - 2) : spec["s_div_idx"]]],
            "steam_post_context": [f"{l.speaker}: {l.clean_text}" if l.speaker else l.clean_text for l in l1[spec["s_rej_idx"] : spec["s_rej_idx"] + 2]],
            "old_pre_context": [f"{l.speaker}: {l.clean_text}" if l.speaker else l.clean_text for l in l2[max(0, spec["o_div_idx"] - 2) : spec["o_div_idx"]]],
            "old_post_context": [f"{l.speaker}: {l.clean_text}" if l.speaker else l.clean_text for l in l2[spec["o_rej_idx"] : spec["o_rej_idx"] + 2]],
            "mid_scene_bridges": bridges_out,
            "matched_tomoya_lines": tomoya_out,
            "has_unique_memorial": spec["has_unique_memorial"],
            "recommended_choices": spec["choices"],
            "dedup_check": {
                "cross_memorial_vs_2005_dups": cross_dup,
                "shared_lead_in_dups": lead_dup,
                "shared_ending_dups": end_dup,
            },
            "notes": spec["notes"],
        }

    OUT_JSON_PATH.write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dump", action="store_true")
    ap.add_argument("--inspect", type=int, default=0)
    args = ap.parse_args()
    if args.dump:
        pass
    elif args.inspect:
        pass
    res = build_v2_alignment()
    print(f"Wrote {OUT_JSON_PATH}")
    for key, s in res["scripts"].items():
        dc = s["dedup_check"]
        print(
            f"{key}: Steam[{s['steam_diverge_offset']}..{s['steam_rejoin_offset']}] ({s['steam_line_count']}L vs v1 {s['v1_offsets']['steam_line_count']}L) | "
            f"2005[{s['old_diverge_offset']}..{s['old_rejoin_offset']}] ({s['old_line_count']}L vs v1 {s['v1_offsets']['old_line_count']}L) | "
            f"bridges={len(s['mid_scene_bridges'])} | tomoya={len(s['matched_tomoya_lines'])} | "
            f"dups=({len(dc['cross_memorial_vs_2005_dups'])},{len(dc['shared_lead_in_dups'])},{len(dc['shared_ending_dups'])})"
        )


if __name__ == "__main__":
    main()
