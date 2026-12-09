import os, sys, collections
sys.path.append(os.path.dirname(__file__))
import disasm

def summarize_calls(dpath, sid, label):
    d, e = disasm.read_seen_index(os.path.join(dpath, "Seen.txt"))
    hdr, code = disasm.decrypt_scenario(d, *e[sid])
    insns = disasm.RLParser(code).parse_all()
    print(f"=== {label} SEEN{sid:04d} (dramatis={hdr['dramatis']}) ===")
    cnt = collections.Counter()
    samples = {}
    for idx, (st, en, kind, val) in enumerate(insns):
        if kind == "CALL":
            ftype, mod, op, argc, ov, args, extra = val
            key = (ftype, mod, op)
            cnt[key] += 1
            if key not in samples:
                samples[key] = (st, en, argc, ov, args, extra, code[st:en])
        elif kind in ("TEXT", "RAWTEXT", "AT"):
            key = kind
            cnt[key] += 1
            if key not in samples:
                samples[key] = (st, en, val, code[st:en])
    for k, c in cnt.most_common(40):
        print(f"  {str(k):15s} x{c:4d}  sample={samples[k][:-1]}")

    # Also print a slice of dialogue with speaker + voice + text!
    print(f"--- Dialogue sample from {label} SEEN{sid:04d} ---")
    shown = 0
    for idx, (st, en, kind, val) in enumerate(insns):
        if kind in ("TEXT", "RAWTEXT") and len(str(val)) > 15 and not str(val).startswith('"June'):
            start_i = max(0, idx - 6)
            end_i = min(len(insns), idx + 4)
            for j in range(start_i, end_i):
                s2, e2, k2, v2 = insns[j]
                if k2 != "LINE":
                    print(f"  {s2:05x} {k2:7s} {v2}   | raw={code[s2:e2]!r}")
            print("  ---")
            shown += 1
            if shown >= 3:
                break

if __name__ == "__main__":
    summarize_calls(disasm.STEAM_DIR, 629, "STEAM")
    summarize_calls(disasm.OLD_DIR, 629, "2005")
