import os, sys, difflib, re
sys.path.append(os.path.dirname(__file__))
import disasm
from map_all_scenes import TARGETS, extract_events
from align_scenes import norm_text

def sim(a, b):
    return difflib.SequenceMatcher(None, a, b).ratio()

def dump_script_diff(sid):
    _, c1, i1, ev1 = extract_events(disasm.STEAM_DIR, sid, False)
    _, c2, i2, ev2 = extract_events(disasm.OLD_DIR, sid, True)
    t1 = [e for e in ev1 if e[1] == "TEXT"]
    t2 = [e for e in ev2 if e[1] == "TEXT"]
    n1 = [norm_text(x[2]) for x in t1]
    n2 = [norm_text(x[2]) for x in t2]

    # Find 2005-only CGs
    cg1 = {e[2][1] for e in ev1 if e[1] == "STR" and not e[2][1].startswith("$")}
    cg2 = [(e[0], e[2][1]) for e in ev2 if e[1] == "STR" and not e[2][1].startswith("$") and e[2][1] not in ("NONE", "KURO", "SIRO")]
    only2 = {x[1] for x in cg2} - cg1

    print(f"\n==================== SEEN{sid:04d} ====================")
    print(f"2005-only CGs: {sorted(only2)}")
    for off2, cg in cg2:
        if cg in only2:
            # find nearest text idx in t2
            ti = min(range(len(t2)), key=lambda idx: abs(t2[idx][0] - off2))
            print(f"  CG {cg} @ 2005 {off2:#x} (near text#{ti}: {t2[ti][2][:60]})")

    # Also find matching blocks via SequenceMatcher on word-overlap / ratio > 0.55
    # Since SequenceMatcher needs exact equality for get_matching_blocks, let's bucket or use greedy anchor matching!
    # Actually, let's check where each 2005 line matches Steam using a sliding window!
    j_hint = 0
    matched = []
    for idx2, s2 in enumerate(n2):
        if len(s2) < 12:
            continue
        best_r, best_j = 0.0, -1
        for j in range(max(0, j_hint - 10), min(len(n1), j_hint + 40)):
            r = sim(s2, n1[j])
            if r > best_r:
                best_r, best_j = r, j
        if best_r >= 0.62:
            matched.append((idx2, best_j, best_r))
            j_hint = best_j + 1
        else:
            # try wider search in case of big insertion
            for j in range(max(0, j_hint - 5), len(n1)):
                r = sim(s2, n1[j])
                if r > best_r:
                    best_r, best_j = r, j
            if best_r >= 0.68:
                matched.append((idx2, best_j, best_r))
                j_hint = best_j + 1

    # Print gaps in matched (where idx2 or idx1 jumps by > 5)
    for k in range(len(matched) - 1):
        a2, a1, _ = matched[k]
        b2, b1, _ = matched[k+1]
        if (b2 - a2) > 4 or (b1 - a1) > 4:
            print(f"  DIVERGE: Steam text#{a1} ({t1[a1][0]:#x}: {t1[a1][2][:50]}) .. text#{b1} ({t1[b1][0]:#x}: {t1[b1][2][:50]}) [{b1-a1-1} lines]")
            print(f"     <---> 2005  text#{a2} ({t2[a2][0]:#x}: {t2[a2][2][:50]}) .. text#{b2} ({t2[b2][0]:#x}: {t2[b2][2][:50]}) [{b2-a2-1} lines]")

if __name__ == "__main__":
    for sid in TARGETS:
        dump_script_diff(sid)
