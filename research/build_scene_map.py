import os, sys, json, re
sys.path.append(os.path.dirname(__file__))
import disasm
from map_all_scenes import TARGETS, extract_events

def list_dir_stems(folder, exts):
    p = os.path.join(disasm.STEAM_DIR, folder)
    if not os.path.isdir(p):
        return set()
    stems = set()
    for fn in os.listdir(p):
        base, ext = os.path.splitext(fn)
        if ext.lower() in exts:
            stems.add(base.upper())
    return stems

def list_old_dir_map(folder, exts):
    p = os.path.join(disasm.OLD_DIR, folder)
    if not os.path.isdir(p):
        return {}
    m = {}
    for fn in os.listdir(p):
        base, ext = os.path.splitext(fn)
        if ext.lower() in exts:
            m[base.upper()] = fn
    return m

def find_divergences(sid):
    _, c1, i1, ev1 = extract_events(disasm.STEAM_DIR, sid, False)
    _, c2, i2, ev2 = extract_events(disasm.OLD_DIR, sid, True)

    # Anchor on common koePlay IDs (monotonic)
    k1 = {e[2][0]: e[0] for e in ev1 if e[1] == "KOE" and e[2]}
    k2 = {e[2][0]: e[0] for e in ev2 if e[1] == "KOE" and e[2]}
    common_koe = sorted((k1[k], k2[k], k) for k in (set(k1) & set(k2)))
    # Filter to strictly increasing in k2
    anchors = []
    last_o2 = -1
    for o1, o2, kid in common_koe:
        if o2 > last_o2:
            anchors.append((o1, o2, kid))
            last_o2 = o2

    t1 = [e for e in ev1 if e[1] == "TEXT"]
    t2 = [e for e in ev2 if e[1] == "TEXT"]
    cg1_all = {e[2][1].upper() for e in ev1 if e[1] == "STR" and not e[2][1].startswith("$")}

    gaps = []
    prev1, prev2 = 0, 0
    for o1, o2, kid in anchors + [(len(c1), len(c2), "EOF")]:
        nt1 = [x for x in t1 if prev1 <= x[0] < o1]
        nt2 = [x for x in t2 if prev2 <= x[0] < o2]
        cgs2 = [e[2][1].upper() for e in ev2 if prev2 <= e[0] < o2 and e[1] == "STR" and not e[2][1].startswith("$") and e[2][1].upper() not in ("NONE", "KURO", "SIRO")]
        has_new_cg = any(c not in cg1_all for c in cgs2)
        if has_new_cg or abs(len(nt1) - len(nt2)) > 15:
            gaps.append((prev1, o1, prev2, o2, nt1, nt2, cgs2))
        prev1, prev2 = o1, o2
    return c1, i1, ev1, c2, i2, ev2, gaps

if __name__ == "__main__":
    steam_g00 = list_dir_stems("g00", {".g00"})
    steam_wav = list_dir_stems("wav", {".wav", ".nwa", ".ogg"})
    steam_gan = list_dir_stems("gan", {".gan"})
    steam_bgm = list_dir_stems("bgm", {".nwa", ".ogg", ".wav", ".mp3"})

    old_g00 = list_old_dir_map("g00", {".g00"})
    old_wav = list_old_dir_map("wav", {".wav", ".nwa", ".ogg"})
    old_gan = list_old_dir_map("gan", {".gan"})
    old_bgm = list_old_dir_map("bgm", {".nwa", ".ogg", ".wav", ".mp3"})

    for sid in TARGETS:
        c1, i1, ev1, c2, i2, ev2, gaps = find_divergences(sid)
        print(f"=== SEEN{sid:04d}: {len(gaps)} gap(s) ===")
        for gi, (s1, e1, s2, e2, nt1, nt2, cgs2) in enumerate(gaps):
            koe2 = [e[2][0] for e in ev2 if s2 <= e[0] < e2 and e[1] == "KOE" and e[2]]
            wav2 = sorted({e[2][0].upper() for e in ev2 if s2 <= e[0] < e2 and e[1].startswith("WAV_") and e[2] and not e[2][0].startswith("$")})
            bgm2 = sorted({e[2][0].upper() for e in ev2 if s2 <= e[0] < e2 and e[1].startswith("BGM_") and e[2] and not e[2][0].startswith("$") and not e[2][0].isdigit()})
            miss_g00 = sorted({c for c in cgs2 if c not in steam_g00 and not c.startswith("S_DTA")})
            miss_wav = [w for w in wav2 if w not in steam_wav]
            miss_bgm = [b for b in bgm2 if b not in steam_bgm]
            print(f"  Gap#{gi}: Steam {s1:#x}..{e1:#x} ({len(nt1)} lines) | 2005 {s2:#x}..{e2:#x} ({len(nt2)} lines)")
            print(f"    2005 koe={len(koe2)}, miss_g00={miss_g00}, miss_wav={miss_wav}, miss_bgm={miss_bgm}")
