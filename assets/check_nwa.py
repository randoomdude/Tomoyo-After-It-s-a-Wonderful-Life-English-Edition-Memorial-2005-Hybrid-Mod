import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import paths

STEAM = paths.STEAM_DIR
ORIG = paths.PC2005_DIR

def parse_nwk(p):
    d = p.read_bytes()
    (cnt,) = struct.unpack_from("<I", d, 0)
    return d, [struct.unpack_from("<III", d, 4 + 12 * i) for i in range(cnt)]

for b in ["z0629.nwk", "z0630.nwk", "z0701.nwk", "z0702.nwk", "z0814.nwk", "z5007.nwk"]:
    sd, se = parse_nwk(STEAM / "koe" / b)
    od, oe = parse_nwk(ORIG / "koe" / b)
    s_ids = [x[2] for x in se]
    # Check gaps and ranges in Steam
    low = [k for k in s_ids if k < 50000]
    high = [k for k in s_ids if k >= 50000]
    print(f"{b}: steam low(<50000)={len(low)} [{min(low)}..{max(low)}], high(>=50000)={len(high)} [{min(high) if high else None}..{max(high) if high else None}]")

# Inspect NWA headers of first overlapping clip in z0629
sd, se = parse_nwk(STEAM / "koe" / "z0629.nwk")
od, oe = parse_nwk(ORIG / "koe" / "z0629.nwk")
smap = {k: (sz, off) for sz, off, k in se}
omap = {k: (sz, off) for sz, off, k in oe}
for k in sorted(set(smap) & set(omap))[:3]:
    ssz, soff = smap[k]
    osz, ooff = omap[k]
    shdr = struct.unpack_from("<HHIIIIIII", sd, soff)
    ohdr = struct.unpack_from("<HHIIIIIII", od, ooff)
    print(f"z0629 koe_id={k}: steam_sz={ssz} hdr={shdr} | 2005_sz={osz} hdr={ohdr}")

# Check z7114.nwk high IDs
zd, ze = parse_nwk(STEAM / "koe" / "z7114.nwk")
print(f"z7114.nwk: count={len(ze)}, ids[:5]={[x[2] for x in ze[:5]]}, ids[-10:]={[x[2] for x in ze[-10:]]}")
