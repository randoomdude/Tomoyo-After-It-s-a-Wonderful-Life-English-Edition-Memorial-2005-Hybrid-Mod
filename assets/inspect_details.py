import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import paths

STEAM = paths.STEAM_DIR
ORIG = paths.PC2005_DIR

s_g00 = {p.name.lower() for p in (STEAM / "g00").iterdir() if p.is_file()}
o_g00 = {p.name.lower(): p for p in (ORIG / "g00").iterdir() if p.is_file()}
only_orig = sorted(set(o_g00) - s_g00)
print(f"g00 only_in_orig ({len(only_orig)}): {only_orig}")

s_koe = {p.name.lower() for p in (STEAM / "koe").iterdir() if p.is_file()}
o_koe = {p.name.lower() for p in (ORIG / "koe").iterdir() if p.is_file()}
print(f"koe only_in_orig ({len(o_koe - s_koe)}): {sorted(o_koe - s_koe)}")

max_koe_id = 0
max_bank = None
for p in sorted((STEAM / "koe").glob("*.nwk")):
    d = p.read_bytes()
    (cnt,) = struct.unpack_from("<I", d, 0)
    if cnt:
        ids = [struct.unpack_from("<III", d, 4 + 12*i)[2] for i in range(cnt)]
        m = max(ids)
        if m > max_koe_id:
            max_koe_id = m
            max_bank = p.name
print(f"Global max koe_id across all 149 Steam .nwk: {max_koe_id} (in {max_bank})")

# Compare koe_id overlap in the 6 affected banks
BANKS = ["z0629.nwk", "z0630.nwk", "z0701.nwk", "z0702.nwk", "z0814.nwk", "z5007.nwk"]
for b in BANKS:
    sd = (STEAM / "koe" / b).read_bytes()
    od = (ORIG / "koe" / b).read_bytes()
    (sc,) = struct.unpack_from("<I", sd, 0)
    (oc,) = struct.unpack_from("<I", od, 0)
    s_entries = {struct.unpack_from("<III", sd, 4+12*i)[2]: struct.unpack_from("<III", sd, 4+12*i) for i in range(sc)}
    o_entries = {struct.unpack_from("<III", od, 4+12*i)[2]: struct.unpack_from("<III", od, 4+12*i) for i in range(oc)}
    same_id_diff_bytes = []
    for k, (osz, ooff, _) in o_entries.items():
        if k in s_entries:
            ssz, soff, _ = s_entries[k]
            if sd[soff:soff+ssz] != od[ooff:ooff+osz]:
                same_id_diff_bytes.append(k)
    only_o_ids = sorted(set(o_entries) - set(s_entries))
    print(f"  {b}: steam={sc}, 2005={oc}, overlap={len(set(o_entries)&set(s_entries))}, "
          f"same_id_diff_audio={len(same_id_diff_bytes)} {same_id_diff_bytes[:10]}, "
          f"only_in_2005={len(only_o_ids)} (min={min(only_o_ids) if only_o_ids else None}, max={max(only_o_ids) if only_o_ids else None})")
