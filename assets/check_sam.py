import json
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import paths

STEAM = paths.STEAM_DIR
ORIG = paths.PC2005_DIR
MAP = paths.RESEARCH_DIR / "cg_gallery_map.json"

data = json.loads(MAP.read_text(encoding="utf-8"))

steam_sams = sorted(p.name for p in (STEAM / "g00").glob("S_CGM_SAM*.g00"))
print(f"Steam S_CGM_SAM* ({len(steam_sams)}): {steam_sams[0]} .. {steam_sams[-1]}")

# Compare header of Steam S_CGM_SAM00.g00 vs 2005 S_CGM_SAM00.g00
for label, p in [("Steam SAM00", STEAM / "g00" / "S_CGM_SAM00.g00"), ("2005 SAM00", ORIG / "g00" / "S_CGM_SAM00.g00")]:
    b = p.read_bytes()
    gtype, w, h = struct.unpack_from("<BHH", b, 0)
    print(f"  {label}: size={len(b)}, type={gtype}, {w}x{h}")

for grp in data["missing_2005_groups"]:
    src = ORIG / "g00" / grp["source_sam"]
    dst_steam = STEAM / "g00" / grp["target_sam"]
    b = src.read_bytes()
    gtype, w, h = struct.unpack_from("<BHH", b, 0)
    print(f"  {grp['source_sam']} -> {grp['target_sam']}: exists_2005={src.exists()}, exists_steam={dst_steam.exists()}, type={gtype}, {w}x{h}, size={len(b)}")
