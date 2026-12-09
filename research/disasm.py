import struct
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import paths

STEAM_DIR = str(paths.STEAM_DIR)
OLD_DIR = str(paths.PC2005_DIR)

def load_xor_key():
    exe_path = os.path.join(STEAM_DIR, "RealLiveEn.exe")
    with open(exe_path, "rb") as f:
        f.seek(0x20FC70)
        return f.read(256)

RL_XOR_KEY = load_xor_key()

def read_seen_index(seen_path):
    with open(seen_path, "rb") as f:
        data = f.read()
    entries = {}
    for i in range(10000):
        off, length = struct.unpack_from("<II", data, i * 8)
        if length > 0:
            entries[i] = (off, length)
    return data, entries

def decrypt_scenario(data, off, length):
    blob = data[off:off+length]
    hdr_size, version, k_off, k_cnt, k_bytes, d_off, d_cnt, d_bytes, data_off, uncomp_size, comp_size = struct.unpack_from("<11I", blob, 0)
    entrypoints = list(struct.unpack_from("<100I", blob, 0x2C))
    kidoku = list(struct.unpack_from(f"<{k_cnt}I", blob, k_off)) if k_cnt else []
    dramatis = []
    p = d_off
    for _ in range(d_cnt):
        slen = struct.unpack_from("<I", blob, p)[0]
        dramatis.append(blob[p+4:p+4+slen].rstrip(b"\x00").decode("cp932", errors="replace"))
        p += 4 + slen
    header_info = {
        "hdr_size": hdr_size,
        "version": version,
        "kidoku": kidoku,
        "dramatis": dramatis,
        "data_off": data_off,
        "uncomp_size": uncomp_size,
        "comp_size": comp_size,
        "entrypoints": entrypoints,
    }
    enc = bytearray(blob[data_off:])
    for i in range(len(enc)):
        enc[i] ^= RL_XOR_KEY[i & 0xFF]
    csize, usize = struct.unpack_from("<II", enc, 0)
    src = memoryview(enc)[8:]
    out = bytearray()
    pos = 0
    while pos < len(src) and len(out) < usize:
        flags = src[pos]
        pos += 1
        for bit in range(8):
            if len(out) >= usize or pos >= len(src):
                break
            if flags & (1 << bit):
                out.append(src[pos])
                pos += 1
            else:
                w = src[pos] | (src[pos + 1] << 8)
                pos += 2
                count = (w & 0xF) + 2
                dist = w >> 4
                for _ in range(count):
                    if len(out) >= usize:
                        break
                    out.append(out[-dist] if 0 < dist <= len(out) else 0)
    return header_info, bytes(out)

class RLParser:
    def __init__(self, code: bytes):
        self.code = code
        self.n = len(code)

    def read_expr(self, p: int):
        """Read a RealLive expression/atom starting at p, return (text_repr, next_p)."""
        c = self.code
        start = p
        # Handle unary/binary/var/literal/paren/string/bareword
        # Actually, expressions are sequences of terms and operators: \ <op>
        def read_term(pos):
            b = c[pos]
            if b == 0x24:  # '$'
                vtype = c[pos + 1]
                if vtype == 0xFF:
                    val = struct.unpack_from("<i", c, pos + 2)[0]
                    return str(val), pos + 6
                elif vtype == 0xC8:
                    return "$store", pos + 2
                else:
                    # variable with [index]
                    if pos + 2 < self.n and c[pos + 2] == 0x5B:  # '['
                        idx_str, np = self.read_expr(pos + 3)
                        assert c[np] == 0x5D, f"Expected ']' at {np:#x}, got {c[np]:#x}"
                        return f"${vtype:02x}[{idx_str}]", np + 1
                    return f"${vtype:02x}", pos + 2
            elif b == 0x28:  # '('
                inner, np = self.read_expr(pos + 1)
                assert c[np] == 0x29, f"Expected ')' at {np:#x}, got {c[np]:#x}"
                return f"({inner})", np + 1
            elif b == 0x5C:  # '\' unary operator (e.g. \x01 = -)
                op = c[pos + 1]
                rhs, np = read_term(pos + 2)
                return f"\\{op:02x}{rhs}", np
            elif b == 0x22:  # '"' quoted string
                np = pos + 1
                while np < self.n:
                    ch = c[np]
                    if ch == 0x22:
                        np += 1
                        break
                    if (0x81 <= ch <= 0x9F) or (0xE0 <= ch <= 0xFC):
                        np += 2
                    else:
                        np += 1
                s = c[pos+1:np-1].decode("cp932", errors="replace")
                return f'"{s}"', np
            elif b == 0x61:  # 'a' special? Let's check
                # Could be bareword starting with 'a' or special arg tag!
                pass
            # Bareword / unquoted string (stops at ), ], ,, \, (, {, }, $, ", 0x0a, 0x21, 0x23, 0x40, 0x00)
            np = pos
            while np < self.n:
                ch = c[np]
                if ch in (0x29, 0x5D, 0x2C, 0x5C, 0x28, 0x7B, 0x7D, 0x24, 0x22, 0x0A, 0x21, 0x23, 0x40, 0x00):
                    break
                if (0x81 <= ch <= 0x9F) or (0xE0 <= ch <= 0xFC):
                    np += 2
                else:
                    np += 1
            if np == pos:
                raise ValueError(f"Empty term at {pos:#x}: next={c[pos:pos+16]!r}")
            return c[pos:np].decode("cp932", errors="replace"), np

        lhs, p = read_term(p)
        parts = [lhs]
        while p < self.n and c[p] == 0x5C:  # '\' binary operator
            op = c[p + 1]
            rhs, p = read_term(p + 2)
            parts.append(f"\\{op:02x}{rhs}")
        return "".join(parts), p

    def read_arglist(self, p: int):
        """Read (...) or {...} argument list, return (args_list, next_p)."""
        c = self.code
        open_ch = c[p]
        close_ch = 0x29 if open_ch == 0x28 else 0x7D
        p += 1
        args = []
        while p < self.n and c[p] != close_ch:
            if c[p] == 0x2C:  # ','
                p += 1
                continue
            if c[p] == 0x0A:  # LINE inside {...}
                line = struct.unpack_from("<H", c, p + 1)[0]
                p += 3
                continue
            if c[p] == 0x21:  # KIDOKU inside {...}
                p += 3
                continue
            if c[p] == 0x28 or c[p] == 0x7B:
                sub, p = self.read_arglist(p)
                args.append(sub)
            elif c[p] == 0x61 and p + 1 < self.n:
                # 'a' special parameter tag: a(<...>), a{<...>}, or a<1B><expr>
                tag = c[p + 1]
                if tag in (0x28, 0x7B):
                    sub, p = self.read_arglist(p + 1)
                    args.append(("a", sub))
                else:
                    # e.g. a\x00 <expr>
                    expr, p = self.read_expr(p + 2)
                    args.append((f"a{tag:02x}", expr))
            elif c[p:p+3] == b"###":
                # ###PRINT(...) etc.
                np = p + 3
                while np < self.n and c[np] not in (0x28, 0x7B, close_ch, 0x0A):
                    np += 1
                name = c[p+3:np].decode("cp932", errors="replace")
                if np < self.n and c[np] in (0x28, 0x7B):
                    sub, p = self.read_arglist(np)
                    args.append((f"###{name}", sub))
                else:
                    p = np
                    args.append(f"###{name}")
            else:
                expr, p = self.read_expr(p)
                args.append(expr)
        assert p < self.n and c[p] == close_ch, f"Unclosed arglist at {p:#x}"
        return args, p + 1

    def parse_all(self, max_insns=None):
        c = self.code
        p = 0
        insns = []
        while p < self.n:
            if max_insns and len(insns) >= max_insns:
                break
            start = p
            b = c[p]
            if b == 0x0A:  # line number
                line = struct.unpack_from("<H", c, p + 1)[0]
                p += 3
                insns.append((start, p, "LINE", line))
            elif b == 0x21:  # kidoku
                kid = struct.unpack_from("<H", c, p + 1)[0]
                p += 3
                insns.append((start, p, "KIDOKU", kid))
            elif b == 0x2C:  # comma
                p += 1
                insns.append((start, p, "COMMA", None))
            elif b == 0x00:  # EOF / null
                p += 1
                insns.append((start, p, "NULL", None))
            elif b == 0x24:  # assignment
                expr, p = self.read_expr(p)
                insns.append((start, p, "ASSIGN", expr))
            elif b == 0x40:  # '@' textout / debug?
                # Let's see what follows '@'
                # Prompt: @\x01\x00"text" or @\x01\x00...
                tag = c[p+1:p+3]
                p += 3
                insns.append((start, p, "AT", tag.hex()))
            elif b == 0x23:  # '#' function call
                ftype, mod, op, argc, ov = struct.unpack_from("<BBHHB", c, p + 1)
                p += 8
                args = None
                extra = None
                if ftype == 0 and mod == 1 and op in (0, 5):
                    # goto / gosub: 4-byte target directly, NO arglist!
                    target = struct.unpack_from("<I", c, p)[0]
                    p += 4
                    extra = ("TARGET", target)
                else:
                    if p < self.n and c[p] in (0x28, 0x7B):
                        args, p = self.read_arglist(p)
                    if ftype == 0 and mod == 1 and op in (1, 2, 6, 7):
                        target = struct.unpack_from("<I", c, p)[0]
                        p += 4
                        extra = ("TARGET", target)
                    elif ftype == 0 and mod == 1 and op in (3, 8):
                        # goto_on / gosub_on: {argc x 4B targets}
                        assert c[p] == 0x7B, f"Expected '{{' for goto_on at {p:#x}"
                        p += 1
                        targets = list(struct.unpack_from(f"<{argc}I", c, p))
                        p += argc * 4
                        assert c[p] == 0x7D, f"Expected '}}' after goto_on at {p:#x}"
                        p += 1
                        extra = ("TARGETS", targets)
                    elif ftype == 0 and mod == 1 and op in (4, 9):
                        # goto_case / gosub_case: { (case_expr) target ... }
                        assert c[p] == 0x7B, f"Expected '{{' for goto_case at {p:#x}"
                        p += 1
                        cases = []
                        for _ in range(argc):
                            assert c[p] == 0x28, f"Expected '(' in goto_case at {p:#x}"
                            if c[p + 1] == 0x29:
                                val = "default"
                                p += 2
                            else:
                                val, p = self.read_expr(p + 1)
                                assert c[p] == 0x29
                                p += 1
                            tgt = struct.unpack_from("<I", c, p)[0]
                            p += 4
                            cases.append((val, tgt))
                        assert c[p] == 0x7D
                        p += 1
                        extra = ("CASES", cases)
                insns.append((start, p, "CALL", (ftype, mod, op, argc, ov, args, extra)))
            elif b == 0x22:  # quoted text
                txt, p = self.read_expr(p)
                insns.append((start, p, "TEXT", txt))
            else:
                # Bare text line!
                np = p
                while np < self.n:
                    ch = c[np]
                    if ch in (0x0A, 0x21, 0x23, 0x24, 0x40, 0x00):
                        break
                    if (0x81 <= ch <= 0x9F) or (0xE0 <= ch <= 0xFC):
                        np += 2
                    else:
                        np += 1
                if np == p:
                    raise ValueError(f"Unknown byte {b:#x} at {p:#x}, ctx={c[max(0,p-16):p+32]!r}")
                txt = c[p:np].decode("cp932", errors="replace")
                p = np
                insns.append((start, p, "RAWTEXT", txt))
        return insns

if __name__ == "__main__":
    d, e = read_seen_index(os.path.join(STEAM_DIR, "Seen.txt"))
    hdr, code = decrypt_scenario(d, *e[630])
    parser = RLParser(code)
    insns = parser.parse_all(max_insns=60)
    for st, en, kind, val in insns:
        print(f"{st:05x}..{en:05x} {kind:7s} {val}")
