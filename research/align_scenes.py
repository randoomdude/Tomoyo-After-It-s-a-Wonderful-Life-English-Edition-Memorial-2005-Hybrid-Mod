import os, sys, difflib, re, json
sys.path.append(os.path.dirname(__file__))
import disasm
from map_all_scenes import TARGETS, extract_events

def norm_text(s):
    s = re.sub(r'[\x00-\x1f]', ' ', str(s))
    s = re.sub(r'【"([^"]+)"】', r'\1: ', s)
    s = s.replace('\\"', '"').strip('" ')
    s = re.sub(r'\s+', ' ', s).lower()
    return s

def align_one(sid):
    _, c1, i1, ev1 = extract_events(disasm.STEAM_DIR, sid, False)
    _, c2, i2, ev2 = extract_events(disasm.OLD_DIR, sid, True)
    t1 = [e for e in ev1 if e[1] == "TEXT"]
    t2 = [e for e in ev2 if e[1] == "TEXT"]

    # Match using koePlay or CG/BGM or text similarity!
    # Actually, let's build a coarse anchor list using STR/BGM/WAV and fuzzy text!
    s1 = [norm_text(x[2]) for x in t1]
    s2 = [norm_text(x[2]) for x in t2]

    # Use difflib on 4-word prefixes or full normalized text? Translations differ (Memorial vs Doki),
    # so let's also match on CG/BGM/koe_id (non-Tomoya koe_ids are often identical!)
    k1 = {e[2][0]: idx for idx, e in enumerate(ev1) if e[1] == "KOE" and e[2]}
    k2 = {e[2][0]: idx for idx, e in enumerate(ev2) if e[1] == "KOE" and e[2]}
    common_koe = set(k1) & set(k2)

    print(f"\n================ SEEN{sid:04d} ================")
    print(f"Steam texts={len(t1)}, 2005 texts={len(t2)}, common exact koe_ids={len(common_koe)}")

    # Find contiguous blocks of 2005 that have CGs (especially HCG/CG17/CG18) or no matching Steam lines
    # Let's list all STR (CGs) in 2005 vs Steam!
    cg1 = [(e[0], e[2][1]) for e in ev1 if e[1] == "STR" and e[2][1] not in ("NONE", "KURO", "SIRO") and not e[2][1].startswith("$")]
    cg2 = [(e[0], e[2][1]) for e in ev2 if e[1] == "STR" and e[2][1] not in ("NONE", "KURO", "SIRO") and not e[2][1].startswith("$")]
    set1 = {x[1] for x in cg1}
    set2 = {x[1] for x in cg2}
    only2 = sorted(set2 - set1)
    only1 = sorted(set1 - set2)
    print(f"  2005-only STR/CGs: {only2}")
    print(f"  Steam-only STR/CGs: {only1}")

    # Find where common_koe IDs map: (ev1_idx, ev2_idx, off1, off2, koe_id)
    anchors = []
    for kid in common_koe:
        idx1, idx2 = k1[kid], k2[kid]
        anchors.append((ev1[idx1][0], ev2[idx2][0], kid))
    anchors.sort()
    # Print gaps where 2005 has large unanchored spans or 2005-only CGs
    prev1, prev2 = 0, 0
    for o1, o2, kid in anchors + [(len(c1), len(c2), "EOF")]:
        # count texts in [prev1..o1] and [prev2..o2]
        nt1 = sum(1 for x in t1 if prev1 <= x[0] < o1)
        nt2 = sum(1 for x in t2 if prev2 <= x[0] < o2)
        cgs_in_2 = [x[1] for x in cg2 if prev2 <= x[0] < o2]
        cgs_in_1 = [x[1] for x in cg1 if prev1 <= x[0] < o1]
        if abs(nt1 - nt2) > 5 or any(c in only2 for c in cgs_in_2) or any(c in only1 for c in cgs_in_1):
            print(f"  GAP: Steam {prev1:#x}..{o1:#x} ({nt1} lines, CGs={cgs_in_1[:5]})  <-->  2005 {prev2:#x}..{o2:#x} ({nt2} lines, CGs={cgs_in_2[:8]})")
        prev1, prev2 = o1, o2

if __name__ == "__main__":
    for sid in TARGETS:
        align_one(sid)
