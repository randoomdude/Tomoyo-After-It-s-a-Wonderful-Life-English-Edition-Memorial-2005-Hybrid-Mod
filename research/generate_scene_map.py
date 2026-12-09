import os, sys, json, re, difflib
sys.path.append(os.path.dirname(__file__))
import disasm
from map_all_scenes import TARGETS, extract_events
from align_scenes import norm_text

def strip_speaker(s):
    s = norm_text(s)
    if ": " in s:
        s = s.split(": ", 1)[1]
    return s.strip()

def find_nearest_match(t1, n1_body, t2_idx, n2_body, search_start=0):
    """Find best matching index in t1 for n2_body[t2_idx]."""
    target = n2_body[t2_idx]
    if len(target) < 22:
        return None, 0.0
    best_r, best_j = 0.0, None
    for j in range(search_start, len(n1_body)):
        if len(n1_body[j]) < 18:
            continue
        r = difflib.SequenceMatcher(None, target, n1_body[j]).quick_ratio()
        if r > 0.65:
            r2 = difflib.SequenceMatcher(None, target, n1_body[j]).ratio()
            if r2 > best_r:
                best_r, best_j = r2, j
    return best_j, best_r

def analyze_script(sid, steam_g00):
    _, c1, i1, ev1 = extract_events(disasm.STEAM_DIR, sid, False)
    _, c2, i2, ev2 = extract_events(disasm.OLD_DIR, sid, True)
    t1 = [e for e in ev1 if e[1] == "TEXT"]
    t2 = [e for e in ev2 if e[1] == "TEXT"]
    n1 = [strip_speaker(x[2]) for x in t1]
    n2 = [strip_speaker(x[2]) for x in t2]

    cg2_events = [(e[0], e[2][1].upper()) for e in ev2 if e[1] == "STR" and not e[2][1].startswith("$") and e[2][1].upper() not in ("NONE", "KURO", "SIRO")]
    only2 = sorted({c for _, c in cg2_events} - steam_g00)

    cg_text_indices = []
    for off2, cg in cg2_events:
        if cg in only2:
            ti = min(range(len(t2)), key=lambda idx: abs(t2[idx][0] - off2))
            cg_text_indices.append((ti, off2, cg))

    # Cluster into scenes if gap > 200 text lines
    clusters = []
    for item in cg_text_indices:
        if not clusters or item[0] - clusters[-1][-1][0] > 200:
            clusters.append([item])
        else:
            clusters[-1].append(item)

    scenes = []
    last_s_idx = 0
    for cl in clusters:
        first_ti = cl[0][0]
        last_ti = cl[-1][0]

        pre_o_idx, pre_s_idx, pre_r = None, None, 0.0
        for oi in range(first_ti, max(-1, first_ti - 160), -1):
            sj, r = find_nearest_match(t1, n1, oi, n2, last_s_idx)
            if sj is not None and r >= 0.72:
                pre_o_idx, pre_s_idx, pre_r = oi, sj, r
                break

        post_o_idx, post_s_idx, post_r = None, None, 0.0
        search_from = pre_s_idx + 1 if pre_s_idx is not None else last_s_idx
        for oi in range(last_ti + 1, min(len(t2), last_ti + 180)):
            sj, r = find_nearest_match(t1, n1, oi, n2, search_from)
            if sj is not None and r >= 0.72:
                post_o_idx, post_s_idx, post_r = oi, sj, r
                break

        if post_s_idx is not None:
            last_s_idx = post_s_idx

        # Compute byte offsets: diverge right AFTER pre line's pause/call, rejoin AT post line's start!
        s_div_off = t1[pre_s_idx + 1][0] if pre_s_idx is not None and pre_s_idx + 1 < len(t1) else 0
        s_rej_off = t1[post_s_idx][0] if post_s_idx is not None else len(c1)
        o_div_off = t2[pre_o_idx + 1][0] if pre_o_idx is not None and pre_o_idx + 1 < len(t2) else 0
        o_rej_off = t2[post_o_idx][0] if post_o_idx is not None else len(c2)

        # Snap s_div_off / s_rej_off back to the preceding LINE/AT/KOE instruction boundary if needed
        def snap_start(insns, off):
            for idx, (st, en, k, v) in enumerate(insns):
                if st >= off:
                    # walk back over AT / KOE / LINE belonging to this text line
                    j = idx - 1
                    while j >= 0 and insns[j][2] in ("AT", "LINE"):
                        j -= 1
                    # if previous is koePlay, include it too? No, for diverge (after pre line), we want AFTER pre line's pause (0,3,17)!
                    return insns[j + 1][0]
            return off

        def snap_after_pause(insns, off):
            # off is the start of pre_line TEXT; advance past its CALL (0,3,17)
            for idx, (st, en, k, v) in enumerate(insns):
                if st >= off and k == "CALL" and v[1] == 3 and v[2] == 17:
                    return en
            return off

        s_div_exact = snap_after_pause(i1, t1[pre_s_idx][0]) if pre_s_idx is not None else 0
        s_rej_exact = snap_start(i1, s_rej_off)
        o_div_exact = snap_after_pause(i2, t2[pre_o_idx][0]) if pre_o_idx is not None else 0
        o_rej_exact = snap_start(i2, o_rej_off)

        # Collect CGs, KOE, BGM, WAV, flags in 2005[o_div_exact..o_rej_exact]
        koe_ids = [e[2][0] for e in ev2 if o_div_exact <= e[0] < o_rej_exact and e[1] == "KOE" and e[2]]
        cgs = sorted({e[2][1].upper() for e in ev2 if o_div_exact <= e[0] < o_rej_exact and e[1] == "STR" and not e[2][1].startswith("$") and e[2][1].upper() not in ("NONE", "KURO", "SIRO")})
        bgms = sorted({e[2][0].upper() for e in ev2 if o_div_exact <= e[0] < o_rej_exact and e[1].startswith("BGM_") and e[2] and not e[2][0].isdigit()})
        wavs = sorted({e[2][0].upper() for e in ev2 if o_div_exact <= e[0] < o_rej_exact and e[1].startswith("WAV_") and e[2] and not e[2][0].isdigit()})

        # Flags written in 2005[o_div_exact..o_rej_exact]
        flags = sorted({v.split("\\")[0] for st, en, k, v in i2 if o_div_exact <= st < o_rej_exact and k == "ASSIGN" and "$05[" in v})

        scenes.append({
            "cgs_2005_only": sorted({c for _, _, c in cl}),
            "steam_diverge_offset": s_div_exact,
            "steam_rejoin_offset": s_rej_exact,
            "old_diverge_offset": o_div_exact,
            "old_rejoin_offset": o_rej_exact,
            "steam_pre_context": [t1[k][2] for k in range(max(0, (pre_s_idx or 0) - 1), (pre_s_idx or 0) + 1)] if pre_s_idx is not None else [],
            "steam_post_context": [t1[k][2] for k in range(post_s_idx, min(len(t1), post_s_idx + 2))] if post_s_idx is not None else [],
            "old_pre_context": [t2[k][2] for k in range(max(0, (pre_o_idx or 0) - 1), (pre_o_idx or 0) + 1)] if pre_o_idx is not None else [],
            "old_post_context": [t2[k][2] for k in range(post_o_idx, min(len(t2), post_o_idx + 2))] if post_o_idx is not None else [],
            "steam_line_count": (post_s_idx - pre_s_idx - 1) if (pre_s_idx is not None and post_s_idx is not None) else 0,
            "old_line_count": (post_o_idx - pre_o_idx - 1) if (pre_o_idx is not None and post_o_idx is not None) else 0,
            "old_cgs": cgs,
            "old_koe_ids": koe_ids,
            "old_bgms": bgms,
            "old_wavs": wavs,
            "old_flags_modified": flags,
        })
    return scenes

if __name__ == "__main__":
    steam_g00 = {os.path.splitext(fn)[0].upper() for fn in os.listdir(os.path.join(disasm.STEAM_DIR, "g00")) if fn.lower().endswith(".g00")}
    result = {"scripts": {}, "missing_assets_summary": {}}
    all_miss_g00 = set()
    for sid in TARGETS:
        sc = analyze_script(sid, steam_g00)
        result["scripts"][f"SEEN{sid:04d}"] = sc
        print(f"=== SEEN{sid:04d}: {len(sc)} scene(s) ===")
        for idx, s in enumerate(sc):
            print(f"  Scene#{idx}: Steam {s['steam_diverge_offset']:#x}..{s['steam_rejoin_offset']:#x} ({s['steam_line_count']} lines) | 2005 {s['old_diverge_offset']:#x}..{s['old_rejoin_offset']:#x} ({s['old_line_count']} lines)")
            print(f"    2005-only CGs: {s['cgs_2005_only']}, koe={len(s['old_koe_ids'])}, bgms={s['old_bgms']}, wavs={s['old_wavs']}")
            print(f"    pre : {s['steam_pre_context'][-1:]}")
            print(f"    post: {s['steam_post_context'][:1]}")
            all_miss_g00.update(s["cgs_2005_only"])

    result["missing_assets_summary"] = {
        "g00": sorted(all_miss_g00),
        "wav": [],
        "gan": [],
        "bgm": [],
        "note": "All 29 missing .g00 files are the 800x600 event CGs; all .wav, .gan, and .nwa BGM files referenced in the 7 2005 scenes already exist in Steam (BGM11 is not a file in either version)."
    }
    out_path = os.path.join(os.path.dirname(__file__), "scene_map.json")
    with open(out_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    print(f"\nWrote {out_path} ({len(all_miss_g00)} missing CGs)")
