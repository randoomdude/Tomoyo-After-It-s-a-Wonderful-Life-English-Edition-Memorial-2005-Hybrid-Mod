import os, sys, json
sys.path.append(os.path.dirname(__file__))
import disasm
from inspect_gallery import read_cgm
from build_cg_gallery_map import parse_9033_slots

def main():
    s_cgm = read_cgm(os.path.join(disasm.STEAM_DIR, "dat", "mode.cgm"))
    o_cgm = read_cgm(os.path.join(disasm.OLD_DIR, "dat", "mode.cgm"))

    steam_entries = [{"index": flag, "name": name} for flag, name in s_cgm]
    s_name_set = {name for _, name in s_cgm}
    o_only = [name for _, name in o_cgm if name not in s_name_set]
    append_entries = [{"index": 69 + i, "name": name} for i, name in enumerate(o_only)]
    name_to_new_idx = {e["name"]: e["index"] for e in steam_entries + append_entries}

    # Map the 12 missing 2005 CG groups from 2005 SEEN9033 goto_case blocks
    _, _, _, o_slots = parse_9033_slots(disasm.OLD_DIR)
    # In 2005 SEEN9033: block 0 has 0..19 (S_CGM_SAM00..19), block 1 has 0..14 (S_CGM_SAM20..34)
    missing_groups = []
    target_slot = 36
    for (b_idx, case_val) in sorted(o_slots):
        sam_idx = b_idx * 20 + case_val
        cgs = o_slots[(b_idx, case_val)]
        if any(c in name_to_new_idx and name_to_new_idx[c] >= 69 for c in cgs):
            missing_groups.append({
                "source_sam": f"S_CGM_SAM{sam_idx:02d}.g00",
                "target_sam": f"S_CGM_SAM{target_slot:02d}.g00",
                "target_slot_index": target_slot,
                "cgs": [{"name": c, "mode_cgm_index": name_to_new_idx[c]} for c in cgs],
            })
            target_slot += 1

    out = {
        "steam_mode_cgm_count": len(steam_entries),
        "steam_mode_cgm_entries": steam_entries,
        "append_mode_cgm_count": len(append_entries),
        "append_mode_cgm_entries": append_entries,
        "total_mode_cgm_count": len(steam_entries) + len(append_entries),
        "missing_2005_groups_count": len(missing_groups),
        "missing_2005_groups": missing_groups,
        "seen9033_analysis": {
            "slots_per_page": 20,
            "grid_layout": "4 columns x 5 rows ($0b[1] = slot / 4, $0b[2] = slot % 4)",
            "steam_current_pages": 2,
            "steam_current_slots": 36,
            "steam_page_0_slots": "0..19 (S_CGM_SAM00..19, 20 slots)",
            "steam_page_1_slots": "20..35 (S_CGM_SAM20..35, 16 slots; slots 16..19 on Page 1 are currently empty)",
            "page_variable": "$06[1013] (0-indexed); SAM filename uses 20 * $06[1013] + $0b[0]",
            "page_cycle_offset": "0x0f7f: ($06[1013] + 1) % 2 -> change modulo 2 to modulo 3 for 3 pages",
            "backgrounds": {
                "S_CGM_BG00.g00": "Page 0 ($06[1013] == 0), already in Steam\\g00 and SEEN9033 @ 0x14ba",
                "S_CGM_BG01.g00": "Page 1 ($06[1013] == 1), already in Steam\\g00 and SEEN9033 @ 0x1533",
                "S_CGM_BG02.g00": "Page 2 ($06[1013] == 2), already in Steam\\g00 and SEEN9033 @ 0x1589"
            },
            "page_buttons": {
                "steam_buttons": [
                    {"id": 1, "sprite": "S_CGM_BTN00", "pos": [23, 122], "hitbox_x": [23, 65], "hitbox_y": [122, 137]},
                    {"id": 2, "sprite": "S_CGM_BTN00", "pos": [72, 122], "hitbox_x": [72, 130], "hitbox_y": [122, 137]}
                ],
                "2005_buttons": [
                    {"id": 1, "pos": [8, 122]},
                    {"id": 2, "pos": [72, 122]},
                    {"id": 3, "pos": [136, 122]}
                ],
                "note": "Steam uses 2 buttons (Prev/Next or Page1/Page2) and already supports S_CGM_BG02.g00. Adding Page 2 ($06[1013] == 2) is clean with NO custom UI art needed."
            },
            "denominator_handling": "Per-slot total ($00[300 + slot]) and unlocked ($00[200 + slot]) are computed dynamically via cgStatus (0,1,16) checks in goto_case blocks, so S_CGM_NUM00 / S_CGM_SLASH00 update automatically.",
            "slot_placement_options": [
                "Option A (zero filename-formula change): Place first 4 groups (S_CGM_SAM36..39) in Page 1's 4 empty slots (case 16..19 in goto_case #1) and remaining 8 groups (S_CGM_SAM40..47) on Page 2 (case 0..7 in new goto_case #2).",
                "Option B (dedicated 12-slot Page 2): Keep Page 1 at 16 slots and place all 12 groups (S_CGM_SAM36..47) on Page 2 (case 0..11 in new goto_case #2), adjusting the SAM filename offset on Page 2 from 20*$06[1013]+$0b[0] (40+) to 36+$0b[0]."
            ]
        }
    }

    out_path = os.path.join(os.path.dirname(__file__), "cg_gallery_map.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=2, ensure_ascii=False)
    print(f"Wrote {out_path}: {len(steam_entries)} steam + {len(append_entries)} append = {out['total_mode_cgm_count']} total; {len(missing_groups)} groups.")

if __name__ == "__main__":
    main()
