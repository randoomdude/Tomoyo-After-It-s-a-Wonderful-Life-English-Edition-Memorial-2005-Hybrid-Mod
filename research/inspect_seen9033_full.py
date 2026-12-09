import os, sys
sys.path.append(os.path.dirname(__file__))
import disasm

def dump_9033(dpath, label):
    d, e = disasm.read_seen_index(os.path.join(dpath, "Seen.txt"))
    _, code = disasm.decrypt_scenario(d, *e[9033])
    insns = disasm.RLParser(code).parse_all()
    print(f"================ {label} SEEN9033 ================")
    for idx, (st, en, k, v) in enumerate(insns):
        if k == "CALL":
            ftype, mod, op, argc, ov, args, extra = v
            # Print page/button/slot/CG logic
            if (mod == 1 and op in (4, 16)) or (mod in (72, 82) and op in (1000, 1500)) or (mod == 10 and op == 0):
                print(f"  {st:05x} CALL ({ftype},{mod},{op}) args={args} extra={extra}")
            elif mod == 1 and op in (0, 1, 2) and args and any(x in str(args) for x in ["1001", "1002", "1003", "1004", "1006", "1012", "1013"]):
                print(f"  {st:05x} JUMP ({mod},{op}) args={args} -> {extra}")
        elif k == "ASSIGN" and any(x in v for x in ["$05[1003]", "$05[1004]", "$05[1012]", "$05[1013]", "$00[", "$0b["]):
            if "100" in v or "300" in v or "101" in v or "$0b[10]" in v:
                print(f"  {st:05x} ASGN {v}")

if __name__ == "__main__":
    dump_9033(disasm.STEAM_DIR, "STEAM")
    dump_9033(disasm.OLD_DIR, "2005")
