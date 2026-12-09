import json
import re
import struct
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import paths
sys.path.insert(0, str(paths.SCRIPTER_DIR))
from rl_tool import Scenario, SeenArchive, parse_bytecode

STEAM = paths.STEAM_DIR
ORIG = paths.PC2005_DIR
ROOT = paths.REPO_ROOT
SCENE_MAP = paths.RESEARCH_DIR / "scene_map.json"
V2_ALIGNMENT = paths.RESEARCH_DIR / "v2_alignment.json"
STAGE_KOE = paths.STAGE_DIR / "koe"
VOICE_MAP_OUT = paths.ASSETS_DIR / "voice_id_map.json"
REPORT_OUT = paths.ASSETS_DIR / "koe_build_report.json"

LOCAL_OFFSET = 80000  # Maps local clip_id -> 80000 + clip_id (strictly < 100000, above Steam's max <= 50599)


def read_nwk(path: Path) -> dict[int, bytes]:
    raw = path.read_bytes()
    (count,) = struct.unpack_from("<I", raw, 0)
    clips: dict[int, bytes] = {}
    for i in range(count):
        size, offset, koe_id = struct.unpack_from("<III", raw, 4 + 12 * i)
        assert offset + size <= len(raw), f"{path.name}: entry {i} out of bounds"
        assert koe_id not in clips, f"{path.name}: duplicate koe_id {koe_id}"
        clips[koe_id] = raw[offset : offset + size]
    return clips


def validate_nwa(clip_bytes: bytes, label: str) -> None:
    assert len(clip_bytes) >= 44, f"{label}: NWA too short ({len(clip_bytes)})"
    ch, bps, freq, comp, dummy, blocks, raw_size, comp_size, samples = struct.unpack_from("<HHIIIIIII", clip_bytes, 0)
    assert ch in (1, 2), f"{label}: unexpected channels={ch}"
    assert bps in (8, 16), f"{label}: unexpected bps={bps}"
    assert 8000 <= freq <= 96000, f"{label}: unexpected freq={freq}"
    assert comp_size == len(clip_bytes), f"{label}: NWA comp_size={comp_size} != len={len(clip_bytes)}"


def write_nwk(path: Path, clips: dict[int, bytes]) -> None:
    sorted_ids = sorted(clips.keys())
    count = len(sorted_ids)
    header_size = 4 + 12 * count
    cur_off = header_size
    table = bytearray(struct.pack("<I", count))
    payload = bytearray()
    for kid in sorted_ids:
        data = clips[kid]
        sz = len(data)
        table.extend(struct.pack("<III", sz, cur_off, kid))
        payload.extend(data)
        cur_off += sz
    path.write_bytes(bytes(table) + bytes(payload))


def main() -> None:
    STAGE_KOE.mkdir(parents=True, exist_ok=True)
    smap = json.loads(SCENE_MAP.read_text(encoding="utf-8"))

    needed_by_bank: dict[int, set[int]] = defaultdict(set)
    for sc_name, blocks in smap["scripts"].items():
        for blk in blocks:
            for k_str in blk["old_koe_ids"]:
                k = int(k_str)
                needed_by_bank[k // 100000].add(k)

    # Also include any 2005 koePlay IDs referenced inside v2_alignment.json slices
    if V2_ALIGNMENT.is_file():
        v2 = json.loads(V2_ALIGNMENT.read_text(encoding="utf-8"))
        arc_old = SeenArchive.from_file(ORIG / "Seen.txt")
        for sc_name, cfg in v2.get("scripts", {}).items():
            sid = int(cfg["sid"])
            od, or_ = int(cfg["old_diverge_offset"]), int(cfg["old_rejoin_offset"])
            bridges = cfg.get("mid_scene_bridges") or []
            ranges: list[tuple[int, int]] = []
            cur = od
            for br in bridges:
                ranges.append((cur, int(br["old_start_offset"])))
                cur = int(br["old_end_offset"])
            ranges.append((cur, or_))
            insns = parse_bytecode(Scenario.parse_raw(arc_old.scenarios[sid]).bytecode)
            for lo, hi in ranges:
                for ins in insns:
                    if lo <= ins.offset < hi and ins.kind == "FUNC" and (ins.op_type, ins.op_module, ins.op_code) == (1, 23, 0):
                        m = re.search(rb"\(\$\xff(....)", ins.raw, re.S)
                        if m:
                            k = struct.unpack("<i", m.group(1))[0]
                            needed_by_bank[k // 100000].add(k)

    voice_id_map: dict[str, int] = {}
    report: dict[str, dict] = {}

    for bank in sorted(needed_by_bank):
        fname = f"z{bank:04d}.nwk"
        steam_nwk = paths.vanilla_steam_file(Path("koe") / fname)
        orig_nwk = ORIG / "koe" / fname
        assert steam_nwk.exists(), f"Missing Steam bank: {steam_nwk}"
        assert orig_nwk.exists(), f"Missing 2005 bank: {orig_nwk}"

        steam_clips = read_nwk(steam_nwk)
        orig_clips = read_nwk(orig_nwk)

        merged = dict(steam_clips)
        added_ids = []

        for old_koe_id in sorted(needed_by_bank[bank]):
            old_local = old_koe_id % 100000
            assert old_local in orig_clips, f"{fname}: missing 2005 clip {old_local}"
            new_local = LOCAL_OFFSET + old_local
            assert 0 <= new_local < 100000, f"{fname}: new_local {new_local} out of 5-digit range"
            assert new_local not in merged, f"{fname}: collision on {new_local}"

            clip_bytes = orig_clips[old_local]
            validate_nwa(clip_bytes, f"{fname}:{old_local}->{new_local}")
            merged[new_local] = clip_bytes

            new_koe_id = bank * 100000 + new_local
            voice_id_map[str(old_koe_id)] = new_koe_id
            added_ids.append((old_koe_id, new_koe_id))

        out_path = STAGE_KOE / fname
        write_nwk(out_path, merged)

        # Verify written file round-trip and that every Steam clip is byte-for-byte intact
        re_read = read_nwk(out_path)
        assert len(re_read) == len(steam_clips) + len(added_ids)
        for sk, sdata in steam_clips.items():
            assert re_read[sk] == sdata, f"{fname}: Steam clip {sk} modified!"
        for old_koe_id, new_koe_id in added_ids:
            assert re_read[new_koe_id % 100000] == orig_clips[old_koe_id % 100000]

        report[fname] = {
            "steam_clips": len(steam_clips),
            "added_2005_clips": len(added_ids),
            "merged_clips": len(re_read),
            "size_bytes": out_path.stat().st_size,
            "new_local_range": [min(x[1] % 100000 for x in added_ids), max(x[1] % 100000 for x in added_ids)],
        }
        print(f"Built {fname}: steam={len(steam_clips)} + 2005={len(added_ids)} -> total={len(re_read)} ({out_path.stat().st_size:,} bytes)")

    VOICE_MAP_OUT.write_text(json.dumps(voice_id_map, indent=2) + "\n", encoding="utf-8")
    REPORT_OUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(voice_id_map)} mappings to {VOICE_MAP_OUT}")


if __name__ == "__main__":
    main()
