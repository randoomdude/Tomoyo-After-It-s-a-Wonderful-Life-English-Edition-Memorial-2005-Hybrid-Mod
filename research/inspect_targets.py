import os, sys, struct
sys.path.append(os.path.dirname(__file__))
import disasm

def dump_selects_and_ops(dpath, sid, label):
    d, e = disasm.read_seen_index(os.path.join(dpath, "Seen.txt"))
    hdr, code = disasm.decrypt_scenario(d, *e[sid])
    insns = disasm.RLParser(code).parse_all()
    print(f"=== {label} SEEN{sid:04d} (len={len(code)}, insns={len(insns)}) ===")
    # Find select calls (mod=2)
    for idx, (st, en, kind, val) in enumerate(insns):
        if kind == "CALL" and val[1] == 2:
            print(f"  SELECT @ {st:#x}..{en:#x}: {val}")
            print(f"    RAW BYTES: {code[st:en]!r}")
            # print surrounding 5 insns
            for k in range(max(0, idx-3), min(len(insns), idx+6)):
                s2, e2, k2, v2 = insns[k]
                print(f"      [{k2}] {s2:#06x}: {v2}")

if __name__ == "__main__":
    dump_selects_and_ops(disasm.STEAM_DIR, 630, "STEAM")
    dump_selects_and_ops(disasm.OLD_DIR, 630, "2005")
