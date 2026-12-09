import json
import struct
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import paths

STEAM = paths.STEAM_DIR
ORIG = paths.PC2005_DIR
SCENE_MAP = paths.RESEARCH_DIR / "scene_map.json"

data = json.loads(SCENE_MAP.read_text(encoding="utf-8"))
by_bank = defaultdict(set)
for sc_name, blocks in data["scripts"].items():
    for blk in blocks:
        for k_str in blk["old_koe_ids"]:
            k = int(k_str)
            bank = k // 100000
            clip = k % 100000
            by_bank[bank].add((k, clip, sc_name))

def parse_nwk(path: Path):
    raw = path.read_bytes()
    (cnt,) = struct.unpack_from("<I", raw, 0)
    entries = {}
    for i in range(cnt):
        sz, off, kid = struct.unpack_from("<III", raw, 4 + 12 * i)
        entries[kid] = (sz, off, raw[off:off+sz])
    return entries

for bank in sorted(by_bank):
    fname = f"z{bank:04d}.nwk"
    items = sorted(by_bank[bank])
    scripts = sorted({x[2] for x in items})
    s_path = STEAM / "koe" / fname
    o_path = ORIG / "koe" / fname
    s_map = parse_nwk(s_path) if s_path.exists() else {}
    o_map = parse_nwk(o_path) if o_path.exists() else {}
    missing_in_2005 = [k for k, c, _ in items if c not in o_map]
    in_steam = [k for k, c, _ in items if c in s_map]
    same_bytes = [k for k, c, _ in items if c in s_map and c in o_map and s_map[c][2] == o_map[c][2]]
    diff_bytes = [k for k, c, _ in items if c in s_map and c in o_map and s_map[c][2] != o_map[c][2]]
    print(f"Bank {fname} (from {scripts}): needed={len(items)}, steam_total={len(s_map)}, "
          f"steam_max={max(s_map) if s_map else None}, missing_in_2005={missing_in_2005}, "
          f"colliding_with_steam={len(in_steam)}, identical_bytes={len(same_bytes)}, diff_bytes={len(diff_bytes)}")
