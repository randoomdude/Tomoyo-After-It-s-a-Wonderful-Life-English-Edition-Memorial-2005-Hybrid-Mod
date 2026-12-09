import os, sys, struct, json, re
sys.path.append(os.path.dirname(__file__))
import disasm

def read_cgm(path):
    raw = open(path, "rb").read()
    cnt = struct.unpack_from("<I", raw, 0x10)[0]
    enc = bytearray(raw[0x20:])
    for i in range(len(enc)):
        enc[i] ^= disasm.RL_XOR_KEY[i & 0xFF]
    csize, usize = struct.unpack_from("<II", enc, 0)
    src = memoryview(enc)[8:]
    out = bytearray()
    pos = 0
    while pos < len(src) and len(out) < usize:
        flags = src[pos]; pos += 1
        for bit in range(8):
            if len(out) >= usize or pos >= len(src): break
            if flags & (1 << bit):
                out.append(src[pos]); pos += 1
            else:
                w = src[pos] | (src[pos+1] << 8); pos += 2
                for _ in range((w & 0xF) + 2):
                    if len(out) >= usize: break
                    out.append(out[-(w >> 4)] if 0 < (w >> 4) <= len(out) else 0)
    entries = []
    for i in range(cnt):
        rec = out[i*36:(i+1)*36]
        name = rec[:32].split(b"\x00")[0].decode("cp932", errors="replace")
        flag = struct.unpack_from("<I", rec, 32)[0]
        entries.append((flag, name))
    return entries

if __name__ == "__main__":
    s_cgm = read_cgm(os.path.join(disasm.STEAM_DIR, "dat", "mode.cgm"))
    o_cgm = read_cgm(os.path.join(disasm.OLD_DIR, "dat", "mode.cgm"))
    print(f"Steam mode.cgm ({len(s_cgm)}):", [x[1] for x in s_cgm])
    print(f"2005  mode.cgm ({len(o_cgm)}):", [x[1] for x in o_cgm])

    # Check S_CGM_* files in Steam vs 2005
    s_files = sorted(fn for fn in os.listdir(os.path.join(disasm.STEAM_DIR, "g00")) if "CGM_" in fn.upper())
    o_files = sorted(fn for fn in os.listdir(os.path.join(disasm.OLD_DIR, "g00")) if "CGM_" in fn.upper())
    print(f"\nSteam S_CGM* ({len(s_files)}):", s_files)
    print(f"2005  S_CGM* ({len(o_files)}):", o_files)

    # Disassemble Steam SEEN9033 and 2005 SEEN9033 to see slot tables and page logic
    for label, dpath in [("STEAM", disasm.STEAM_DIR), ("2005", disasm.OLD_DIR)]:
        d, e = disasm.read_seen_index(os.path.join(dpath, "Seen.txt"))
        _, code = disasm.decrypt_scenario(d, *e[9033])
        insns = disasm.RLParser(code).parse_all()
        print(f"\n=== {label} SEEN9033 (len={len(code)}, insns={len(insns)}) ===")
        # Find where CG01 / CG03A / HCG appear in insns
        for idx, (st, en, k, v) in enumerate(insns):
            s = str(v)
            if "CG01" in s or "CGM_" in s or "S_CGM" in s or "69" in s or "72" in s or "36" in s or "35" in s:
                if k in ("CALL", "ASSIGN"):
                    print(f"  {st:05x} {k:6s} {v}")
