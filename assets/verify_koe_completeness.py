import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "research"))
import paths
import disasm

ORIG = paths.PC2005_DIR
SCENE_MAP = paths.RESEARCH_DIR / "scene_map.json"

smap = json.loads(SCENE_MAP.read_text(encoding="utf-8"))
raw_seen, seen_idx = disasm.read_seen_index(ORIG / "Seen.txt")

sc_nums = {
    "SEEN0628": 628,
    "SEEN0629": 629,
    "SEEN0630": 630,
    "SEEN0701": 701,
    "SEEN0702": 702,
    "SEEN0814": 814,
    "SEEN5007": 5007,
}

for sc_name, sc_id in sc_nums.items():
    blk = smap["scripts"][sc_name][0]
    off, length = seen_idx[sc_id]
    hdr, bc = disasm.decrypt_scenario(raw_seen, off, length)
    insns = disasm.RLParser(bc).parse_all()
    koe_ids_disasm = []
    for start, end, kind, val in insns:
        if blk["old_diverge_offset"] <= start < blk["old_rejoin_offset"]:
            if kind == "CALL":
                ftype, mod, op, argc, ov, args, extra = val
                if ftype == 1 and mod == 23 and op == 0:
                    koe_ids_disasm.append(args[0])
    map_set = set(blk["old_koe_ids"])
    disasm_set = set(koe_ids_disasm)
    diff1 = disasm_set - map_set
    diff2 = map_set - disasm_set
    print(f"{sc_name}: map_unique={len(map_set)}, disasm_unique={len(disasm_set)}, extra_in_disasm={sorted(diff1)}, extra_in_map={sorted(diff2)}")
