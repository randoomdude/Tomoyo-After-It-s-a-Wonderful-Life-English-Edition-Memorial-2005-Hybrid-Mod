import struct, os, re
from inspect_seen import STEAM_DIR, OLD_DIR, RL_XOR_KEY, read_index

def test_exe():
    for path in [
        os.path.join(STEAM_DIR, "RealLiveEn.exe"),
        os.path.join(OLD_DIR, "RealLive.exe"),
    ]:
        exe = open(path, "rb").read()
        key16 = bytes([0x8b, 0xe5, 0x5d, 0xc3, 0xa1, 0xe0, 0x30, 0x44, 0x00, 0x85, 0xc0, 0x74, 0x09, 0x5f, 0x5e, 0x33])
        idx = exe.find(key16)
        print(os.path.basename(path), "key16 at", hex(idx) if idx >= 0 else "NOT FOUND")
        if idx >= 0:
            found_key = exe[idx:idx+256]
            print("  matches RL_XOR_KEY?", found_key == RL_XOR_KEY)
            if found_key != RL_XOR_KEY:
                for j in range(256):
                    if found_key[j] != RL_XOR_KEY[j]:
                        print(f"  diff at {j}: exe={found_key[j]:#x} vs {RL_XOR_KEY[j]:#x}")
                        break

def test_lzss():
    exe = open(os.path.join(STEAM_DIR, "RealLiveEn.exe"), "rb").read()
    key = exe[0x20fc70:0x20fc70+256]
    print("KEY:", key.hex())
    import inspect_seen as ins
    ins.RL_XOR_KEY = key
    for label, dpath in [("STEAM", STEAM_DIR), ("2005", OLD_DIR)]:
        data, entries = read_index(os.path.join(dpath, "Seen.txt"))
        print(f"--- {label} ---")
        for sid in [628, 629, 630, 701, 702, 814, 5007]:
            h, o, info = ins.decrypt_scenario(data, *entries[sid])
            samples = re.findall(rb"[A-Za-z0-9_.,!?' ]{10,}", o)[:3]
            print(f"  SEEN{sid:04d}: uncomp={info[5]} actual={len(o)} samples={samples}")

if __name__ == "__main__":
    test_exe()
    test_lzss()
