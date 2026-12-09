import os
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import paths

STEAM = paths.STEAM_DIR
ORIG = paths.PC2005_DIR

CGS_29 = [
    "CG17A", "CG17B", "CG18",
    "HCG01", "HCG01Y",
    "HCG03A", "HCG03B",
    "HCG04A", "HCG04B", "HCG04C", "HCG04D", "HCG04E",
    "HCG05A", "HCG05B", "HCG05C",
    "HCG06A", "HCG06B",
    "HCG07",
    "HCG08A", "HCG08B",
    "HCG09A", "HCG09B", "HCG09C",
    "HCG10A", "HCG10B",
    "HCG11A", "HCG11B", "HCG11C", "HCG11D",
]

print("=== 1. Check 29 CGs ===")
for name in CGS_29:
    p_orig = ORIG / "g00" / f"{name}.g00"
    p_steam = STEAM / "g00" / f"{name}.g00"
    # Read g00 header: type (1B), width (<H), height (<H)
    info = "MISSING"
    if p_orig.exists():
        hdr = p_orig.read_bytes()[:16]
        gtype, w, h = struct.unpack_from("<BHH", hdr, 0)
        info = f"orig={p_orig.stat().st_size}B type={gtype} {w}x{h}"
    print(f"  {name:8s}: {info} | steam_exists={p_steam.exists()}")

print("\n=== 2. Folder diff summary (g00, wav, gan, bgm) ===")
for sub in ["g00", "wav", "gan", "bgm", "koe"]:
    s_files = {p.name.lower(): p for p in (STEAM / sub).iterdir() if p.is_file()}
    o_files = {p.name.lower(): p for p in (ORIG / sub).iterdir() if p.is_file()}
    only_orig = sorted(set(o_files) - set(s_files))
    only_steam = sorted(set(s_files) - set(o_files))
    print(f"  {sub}: steam={len(s_files)}, orig={len(o_files)}, only_in_orig={len(only_orig)}, only_in_steam={len(only_steam)}")
    if sub != "koe" and len(only_orig) <= 50:
        print(f"    only_in_orig: {only_orig}")

print("\n=== 3. Inspect .nwk banks ===")
BANKS = ["z0628.nwk", "z0629.nwk", "z0630.nwk", "z0701.nwk", "z0702.nwk", "z0814.nwk", "z5007.nwk"]

def parse_nwk(path: Path):
    data = path.read_bytes()
    (count,) = struct.unpack_from("<I", data, 0)
    entries = []
    pos = 4
    for _ in range(count):
        size, offset, koe_id = struct.unpack_from("<III", data, pos)
        pos += 12
        entries.append((size, offset, koe_id))
    return data, entries

for b in BANKS:
    for label, root in [("STEAM", STEAM), ("2005", ORIG)]:
        p = root / "koe" / b
        if not p.exists():
            print(f"  {b} [{label}]: MISSING")
            continue
        data, entries = parse_nwk(p)
        if not entries:
            print(f"  {b} [{label}]: count=0 size={len(data)}")
            continue
        ids = [e[2] for e in entries]
        is_sorted_id = (ids == sorted(ids))
        offs = [e[1] for e in entries]
        is_sorted_off = (offs == sorted(offs))
        first_off = min(offs)
        hdr_end = 4 + 12 * len(entries)
        # Check NWA header of first entry: channels(H), bps(H), freq(I), comp(I), ...
        s0, o0, id0 = entries[0]
        ch, bps, freq, comp = struct.unpack_from("<HHII", data, o0)
        print(f"  {b} [{label}]: count={len(entries)}, hdr_end={hdr_end}, first_off={first_off}, "
              f"id_range=[{min(ids)}..{max(ids)}], sorted_id={is_sorted_id}, sorted_off={is_sorted_off}, "
              f"first_nwa=(ch={ch},bps={bps},freq={freq},comp={comp})")

print("\n=== 4. Check all Steam .nwk koe_id ranges ===")
all_steam_nwk = sorted((STEAM / "koe").glob("*.nwk"))
print(f"  Total Steam .nwk files: {len(all_steam_nwk)}")
unsorted_banks = []
prefix_mismatch = []
for p in all_steam_nwk:
    data, entries = parse_nwk(p)
    if not entries:
        continue
    ids = [e[2] for e in entries]
    if ids != sorted(ids):
        unsorted_banks.append(p.name)
    bank_num = int(p.stem[1:])
    bad_pfx = [k for k in ids if k // 100000 != bank_num]
    if bad_pfx:
        prefix_mismatch.append((p.name, bad_pfx[:5]))
print(f"  Unsorted Steam banks: {unsorted_banks}")
print(f"  Bank prefix mismatches (k // 100000 != bank_num): {prefix_mismatch[:10]}")
