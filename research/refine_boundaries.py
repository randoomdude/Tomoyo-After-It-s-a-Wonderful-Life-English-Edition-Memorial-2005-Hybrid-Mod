import os, sys, difflib
sys.path.append(os.path.dirname(__file__))
import disasm
from map_all_scenes import TARGETS, extract_events
from align_scenes import norm_text

def show_boundary(sid, s_lo, s_hi, o_lo, o_hi):
    _, c1, i1, ev1 = extract_events(disasm.STEAM_DIR, sid, False)
    _, c2, i2, ev2 = extract_events(disasm.OLD_DIR, sid, True)
    t1 = [e for e in ev1 if s_lo <= e[0] <= s_hi and e[1] == "TEXT"]
    t2 = [e for e in ev2 if o_lo <= e[0] <= o_hi and e[1] == "TEXT"]
    print(f"\n=== SEEN{sid:04d} Steam[{s_lo:#x}..{s_hi:#x}] ({len(t1)}) vs 2005[{o_lo:#x}..{o_hi:#x}] ({len(t2)}) ===")
    print("  -- START (Steam first 12) --")
    for x in t1[:12]:
        print(f"    S {x[0]:05x}: {x[2][:78]}")
    print("  -- START (2005 first 12) --")
    for x in t2[:12]:
        print(f"    O {x[0]:05x}: {x[2][:78]}")
    print("  -- END (Steam last 12) --")
    for x in t1[-12:]:
        print(f"    S {x[0]:05x}: {x[2][:78]}")
    print("  -- END (2005 last 12) --")
    for x in t2[-12:]:
        print(f"    O {x[0]:05x}: {x[2][:78]}")

if __name__ == "__main__":
    ranges = [
        (628, 0x2e00, 0x9c00, 0x3900, 0xbc00),
        (629, 0x3400, 0x5d00, 0x3600, 0x15700),
        (630, 0x2f00, 0x9100, 0x2800, 0xa300),
        (701, 0x1a00, 0xb000, 0x1d00, 0x8600),
        (702, 0x1600, 0x6b00, 0x1a00, 0xa800),
        (814, 0x2900, 0x3000, 0x3100, 0xbb00),
        (814, 0x4f00, 0x5b00, 0xe100, 0x13500),
        (5007, 0x5b00, 0x11c00, 0x7800, 0x18100),
    ]
    for args in ranges:
        show_boundary(*args)
