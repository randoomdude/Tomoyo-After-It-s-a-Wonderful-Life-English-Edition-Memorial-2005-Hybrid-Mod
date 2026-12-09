"""Independent human-readable spot-check inspector for the 7 modified scripts."""
from __future__ import annotations

import os
import sys

from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import paths
import rl_parser
import validate_mod

STAGE_SEEN = os.path.join(validate_mod.STAGE_DIR, "Seen.txt")
STEAM_SEEN = str(paths.vanilla_steam_file("Seen.txt"))


def main() -> int:
    if not os.path.exists(STAGE_SEEN):
        print("stage/Seen.txt not ready yet")
        return 1

    with open(STAGE_SEEN, "rb") as f:
        stage_data = f.read()
    with open(STEAM_SEEN, "rb") as f:
        steam_data = f.read()

    stage_idx = rl_parser.read_seen_index(STAGE_SEEN)
    steam_idx = rl_parser.read_seen_index(STEAM_SEEN)

    for sid in validate_mod.TARGET_SCENES:
        sname = f"SEEN{sid:04d}"
        off, length = stage_idx[sid]
        hdr, bc = rl_parser.parse_seen_blob(stage_data[off : off + length], strict_lzss_eof=False)
        instrs = rl_parser.parse_bytecode(bc)

        s_off, s_len = steam_idx[sid]
        _, s_bc = rl_parser.parse_seen_blob(steam_data[s_off : s_off + s_len], strict_lzss_eof=False)
        s_instrs = rl_parser.parse_bytecode(s_bc)

        steam_sel_set = {tuple(ins.select_choices) for ins in s_instrs if ins.kind == "func" and ins.op_type == 0 and ins.op_mod == 2}
        off_to_idx = {ins.offset: i for i, ins in enumerate(instrs)}

        print(f"\n==================== {sname} ====================")
        # Check text lines without pause immediately following (excluding lines followed by special text opcodes)
        text_no_pause = 0
        for i, ins in enumerate(instrs):
            if ins.kind == "text":
                nxt = instrs[i + 1] if i + 1 < len(instrs) else None
                if nxt is None or not (nxt.kind == "func" and nxt.op_type == 0 and nxt.op_mod == 3):
                    text_no_pause += 1
        s_text_no_pause = 0
        for i, ins in enumerate(s_instrs):
            if ins.kind == "text":
                nxt = s_instrs[i + 1] if i + 1 < len(s_instrs) else None
                if nxt is None or not (nxt.kind == "func" and nxt.op_type == 0 and nxt.op_mod == 3):
                    s_text_no_pause += 1
        print(f"Text lines without immediate mod=3 text-ctrl: stage={text_no_pause} (vanilla Steam={s_text_no_pause})")

        for i, ins in enumerate(instrs):
            if ins.kind == "func" and ins.op_type == 0 and ins.op_mod == 2:
                if tuple(ins.select_choices) in steam_sel_set:
                    continue
                print(f"\n[NEW SELECT @ {ins.offset:#x}] choices={ins.select_choices}")
                # 3 text lines before select
                pre_txts = [x.text for x in instrs[max(0, i - 60) : i] if x.kind == "text"][-3:]
                print("  PRE-CONTEXT:")
                for t in pre_txts:
                    print(f"    {t!r}")

                rejoin_off, traces = validate_mod.compute_branch_rejoin(instrs, off_to_idx, i, ins.argc)
                print(f"  REJOIN @ {hex(rejoin_off) if rejoin_off is not None else 'NONE'}:")
                if rejoin_off is not None and rejoin_off in off_to_idx:
                    ridx = off_to_idx[rejoin_off]
                    post_txts = [x.text for x in instrs[ridx : min(len(instrs), ridx + 80)] if x.kind == "text"][:3]
                    for t in post_txts:
                        print(f"    {t!r}")

                for opt_i, tr in enumerate(traces):
                    print(f"  OPTION {opt_i} ({ins.select_choices[opt_i]!r}): {len(tr['texts'])} texts, {len(tr['koe_ids'])} koes, cgs={sorted(set(tr['cgs']))[:10]}")
                    for sample_t in tr["texts"][:3]:
                        print(f"    head: {sample_t!r}")
                    if len(tr["texts"]) > 3:
                        for sample_t in tr["texts"][-2:]:
                            print(f"    tail: {sample_t!r}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
