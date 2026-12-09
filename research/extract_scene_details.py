import os, sys, difflib, re, json
sys.path.append(os.path.dirname(__file__))
import disasm
from map_all_scenes import TARGETS, extract_events
from align_scenes import norm_text

def find_exact_spans(sid):
    _, c1, i1, ev1 = extract_events(disasm.STEAM_DIR, sid, False)
    _, c2, i2, ev2 = extract_events(disasm.OLD_DIR, sid, True)
    t1 = [e for e in ev1 if e[1] == "TEXT"]
    t2 = [e for e in ev2 if e[1] == "TEXT"]
    n1 = [norm_text(x[2]) for x in t1]
    n2 = [norm_text(x[2]) for x in t2]

    # Use difflib SequenceMatcher on normalized text (or word-level / quick_ratio)
    # Since translations differ slightly, use a custom matcher or SequenceMatcher with character similarity?
    # Actually, let's check SequenceMatcher on first 20 chars or difflib get_close_matches?
    # Even better: common_koe anchors give exact 1-to-1 line pairs! Let's print lines around the gaps!
    k1 = {e[2][0]: e[0] for e in ev1 if e[1] == "KOE" and e[2]}
    k2 = {e[2][0]: e[0] for e in ev2 if e[1] == "KOE" and e[2]}
    common_koe = set(k1) & set(k2)
    anchors = sorted((k1[k], k2[k], k) for k in common_koe)

    print(f"\n==================== SEEN{sid:04d} ====================")
    # Find largest gaps or gaps with 2005-only CGs
    cg1 = {e[2][1] for e in ev1 if e[1] == "STR" and not e[2][1].startswith("$")}
    cg2 = [(e[0], e[2][1]) for e in ev2 if e[1] == "STR" and not e[2][1].startswith("$") and e[2][1] not in ("NONE", "KURO", "SIRO")]
    only2 = {x[1] for x in cg2} - cg1

    prev1, prev2 = 0, 0
    for o1, o2, kid in anchors + [(len(c1), len(c2), "EOF")]:
        nt1 = [x for x in t1 if prev1 <= x[0] < o1]
        nt2 = [x for x in t2 if prev2 <= x[0] < o2]
        cgs_in_2 = [x[1] for x in cg2 if prev2 <= x[0] < o2]
        if abs(len(nt1) - len(nt2)) > 8 or any(c in only2 for c in cgs_in_2):
            print(f"\n[REGION] Steam {prev1:#x}..{o1:#x} ({len(nt1)} lines) <-> 2005 {prev2:#x}..{o2:#x} ({len(nt2)} lines)")
            print("  Steam first 4:", [(hex(x[0]), x[2][:70]) for x in nt1[:4]])
            print("  2005  first 4:", [(hex(x[0]), x[2][:70]) for x in nt2[:4]])
            print("  Steam last  4:", [(hex(x[0]), x[2][:70]) for x in nt1[-4:]])
            print("  2005  last  4:", [(hex(x[0]), x[2][:70]) for x in nt2[-4:]])
        prev1, prev2 = o1, o2

if __name__ == "__main__":
    for sid in TARGETS:
        find_exact_spans(sid)
