import os, sys, re, json
sys.path.append(os.path.dirname(__file__))
import disasm

TARGETS = [628, 629, 630, 701, 702, 814, 5007]

def extract_events(dpath, sid, is_2005=False):
    d, e = disasm.read_seen_index(os.path.join(dpath, "Seen.txt"))
    hdr, code = disasm.decrypt_scenario(d, *e[sid])
    insns = disasm.RLParser(code).parse_all()
    events = []
    for st, en, kind, val in insns:
        if kind == "TEXT":
            events.append((st, "TEXT", val))
        elif kind == "RAWTEXT":
            events.append((st, "TEXT", val))
        elif kind == "CALL":
            ftype, mod, op, argc, ov, args, extra = val
            if is_2005 and mod == 10 and op == 0 and args and len(args) >= 2 and "$12[1900]" in str(args[0]):
                events.append((st, "TEXT", args[1]))
            elif mod == 23 and op == 0:  # koePlay
                events.append((st, "KOE", args))
            elif mod == 20:  # BGM
                events.append((st, f"BGM_{op}", args))
            elif mod == 21:  # WAV/SFX
                events.append((st, f"WAV_{op}", args))
            elif mod == 10 and op == 0 and args and len(args) >= 2 and "$12[19" not in str(args[0]):
                # string assignment (CG/BG/sprite/etc.)
                events.append((st, "STR", args))
            elif ftype == 0 and mod == 1 and op in (11, 12, 18):  # jump/farcall
                events.append((st, f"SYS_{op}", args))
            elif ftype == 0 and mod == 2:  # select
                events.append((st, "SELECT", args))
    return hdr, code, insns, events

if __name__ == "__main__":
    for sid in TARGETS:
        _, c1, _, ev1 = extract_events(disasm.STEAM_DIR, sid, False)
        _, c2, _, ev2 = extract_events(disasm.OLD_DIR, sid, True)
        t1 = [x for x in ev1 if x[1] == "TEXT"]
        t2 = [x for x in ev2 if x[1] == "TEXT"]
        k1 = [x for x in ev1 if x[1] == "KOE"]
        k2 = [x for x in ev2 if x[1] == "KOE"]
        print(f"SEEN{sid:04d}: Steam(bytes={len(c1)}, text={len(t1)}, koe={len(k1)}) | 2005(bytes={len(c2)}, text={len(t2)}, koe={len(k2)})")
