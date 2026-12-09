import os, sys, struct, json
sys.path.append(os.path.dirname(__file__))
import disasm
from inspect_gallery import read_cgm

def parse_9033_slots(dpath):
    d, e = disasm.read_seen_index(os.path.join(dpath, "Seen.txt"))
    _, code = disasm.decrypt_scenario(d, *e[9033])
    insns = disasm.RLParser(code).parse_all()

    # Find all goto_case (0,1,4) on $0b[10]
    cases_blocks = []
    for idx, (st, en, k, v) in enumerate(insns):
        if k == "CALL" and v[0] == 0 and v[1] == 1 and v[2] == 4 and v[6] and v[6][0] == "CASES":
            cases_blocks.append((st, v[6][1]))

    # For each case target, collect CG names in (0,1,16) calls up to the next target / jump
    slot_cgs = {}
    for b_idx, (bst, cases) in enumerate(cases_blocks):
        # sort targets to know each case's byte span
        targets = sorted(set(t for _, t in cases))
        for case_val, tgt in cases:
            if case_val == "default":
                continue
            slot_num = int(case_val) + (21 * b_idx if b_idx > 0 else 0)
            # Wait: let's check actual slot mapping! In 2005, b_idx=0 has 0..20 (21 cases), b_idx=1 has 0..14 (15 cases)!
            # Actually, let's check what $0b[10] is in b_idx=1!
            # Find end of this case block
            next_tgts = [t for t in targets if t > tgt]
            end_off = next_tgts[0] if next_tgts else tgt + 500
            cgs = []
            for st, en, k, v in insns:
                if tgt <= st < end_off and k == "CALL" and v[0] == 0 and v[1] == 1 and v[2] == 16:
                    for arg in (v[5] or []):
                        if isinstance(arg, tuple) and arg[0] == "a01":
                            cgs.append(arg[1])
            slot_cgs[(b_idx, int(case_val))] = cgs
    return code, insns, cases_blocks, slot_cgs

if __name__ == "__main__":
    s_cgm = read_cgm(os.path.join(disasm.STEAM_DIR, "dat", "mode.cgm"))
    o_cgm = read_cgm(os.path.join(disasm.OLD_DIR, "dat", "mode.cgm"))
    s_names = {name for _, name in s_cgm}
    o_only = [name for _, name in o_cgm if name not in s_names]
    print(f"Steam mode.cgm: {len(s_cgm)} entries (0..{len(s_cgm)-1})")
    print(f"2005-only CGs in mode.cgm ({len(o_only)}): {o_only}")

    s_code, s_insns, s_cb, s_slots = parse_9033_slots(disasm.STEAM_DIR)
    o_code, o_insns, o_cb, o_slots = parse_9033_slots(disasm.OLD_DIR)

    print(f"\nSteam SEEN9033 goto_case blocks: {len(s_cb)}, counts={[len(c[1]) for c in s_cb]}")
    for k in sorted(s_slots):
        print(f"  Steam {k}: {s_slots[k]}")
    print(f"\n2005  SEEN9033 goto_case blocks: {len(o_cb)}, counts={[len(c[1]) for c in o_cb]}")
    for k in sorted(o_slots):
        print(f"  2005  {k}: {o_slots[k]}")

    # Also check how Steam SEEN9033 handles page count, denominator, and hitboxes!
    print("\n=== Steam SEEN9033 page & denominator & button details ===")
    for idx, (st, en, k, v) in enumerate(s_insns):
        if k == "CALL" and v[1] in (72, 82) and st < 0x2200:
            print(f"  {st:05x} {v}")
        elif k == "ASSIGN" and st < 0x1400 and ("1003" in v or "1004" in v or "1012" in v or "1013" in v or "300" in v or "100" in v):
            print(f"  {st:05x} ASGN {v}")
