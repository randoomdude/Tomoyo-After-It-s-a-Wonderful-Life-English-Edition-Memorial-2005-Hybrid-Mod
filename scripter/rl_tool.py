#!/usr/bin/env python3
"""
RealLive v10002 (0x2712 / header 0x1d0) bytecode disassembly, patching,
compression/encryption, and Seen.txt archive tool.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Tuple

XOR_KEY = bytes([
    0x8B, 0xE5, 0x5D, 0xC3, 0xA1, 0xE0, 0x30, 0x44, 0x00, 0x85, 0xC0, 0x74, 0x09, 0x5F, 0x5E, 0x33,
    0xC0, 0x5B, 0x8B, 0xE5, 0x5D, 0xC3, 0x8B, 0x45, 0x0C, 0x85, 0xC0, 0x75, 0x14, 0x8B, 0x55, 0xEC,
    0x83, 0xC2, 0x20, 0x52, 0x6A, 0x00, 0xE8, 0xF5, 0x28, 0x01, 0x00, 0x83, 0xC4, 0x08, 0x89, 0x45,
    0x0C, 0x8B, 0x45, 0xE4, 0x6A, 0x00, 0x6A, 0x00, 0x50, 0x53, 0xFF, 0x15, 0x34, 0xB1, 0x43, 0x00,
    0x8B, 0x45, 0x10, 0x85, 0xC0, 0x74, 0x05, 0x8B, 0x4D, 0xEC, 0x89, 0x08, 0x8A, 0x45, 0xF0, 0x84,
    0xC0, 0x75, 0x78, 0xA1, 0xE0, 0x30, 0x44, 0x00, 0x8B, 0x7D, 0xE8, 0x8B, 0x75, 0x0C, 0x85, 0xC0,
    0x75, 0x44, 0x8B, 0x1D, 0xD0, 0xB0, 0x43, 0x00, 0x85, 0xFF, 0x76, 0x37, 0x81, 0xFF, 0x00, 0x00,
    0x04, 0x00, 0x6A, 0x00, 0x76, 0x43, 0x8B, 0x45, 0xF8, 0x8D, 0x55, 0xFC, 0x52, 0x68, 0x00, 0x00,
    0x04, 0x00, 0x56, 0x50, 0xFF, 0x15, 0x2C, 0xB1, 0x43, 0x00, 0x6A, 0x05, 0xFF, 0xD3, 0xA1, 0xE0,
    0x30, 0x44, 0x00, 0x81, 0xEF, 0x00, 0x00, 0x04, 0x00, 0x81, 0xC6, 0x00, 0x00, 0x04, 0x00, 0x85,
    0xC0, 0x74, 0xC5, 0x8B, 0x5D, 0xF8, 0x53, 0xE8, 0xF4, 0xFB, 0xFF, 0xFF, 0x8B, 0x45, 0x0C, 0x83,
    0xC4, 0x04, 0x5F, 0x5E, 0x5B, 0x8B, 0xE5, 0x5D, 0xC3, 0x8B, 0x55, 0xF8, 0x8D, 0x4D, 0xFC, 0x51,
    0x57, 0x56, 0x52, 0xFF, 0x15, 0x2C, 0xB1, 0x43, 0x00, 0xEB, 0xD8, 0x8B, 0x45, 0xE8, 0x83, 0xC0,
    0x20, 0x50, 0x6A, 0x00, 0xE8, 0x47, 0x28, 0x01, 0x00, 0x8B, 0x7D, 0xE8, 0x89, 0x45, 0xF4, 0x8B,
    0xF0, 0xA1, 0xE0, 0x30, 0x44, 0x00, 0x83, 0xC4, 0x08, 0x85, 0xC0, 0x75, 0x56, 0x8B, 0x1D, 0xD0,
    0xB0, 0x43, 0x00, 0x85, 0xFF, 0x76, 0x49, 0x81, 0xFF, 0x00, 0x00, 0x04, 0x00, 0x6A, 0x00, 0x76,
])


def is_sjis_lead(b: int) -> bool:
    return (0x81 <= b <= 0x9F) or (0xE0 <= b <= 0xFC)


def xor_crypt(data: bytes) -> bytes:
    return bytes(b ^ XOR_KEY[i & 0xFF] for i, b in enumerate(data))


def lzss_decompress(comp: bytes, expected_uncomp: Optional[int] = None) -> bytes:
    dec = xor_crypt(comp)
    if len(dec) < 8:
        raise ValueError(f"Compressed block too short: {len(dec)}")
    packed_sz, unpacked_sz = struct.unpack_from("<II", dec, 0)
    if expected_uncomp is not None and unpacked_sz != expected_uncomp:
        raise ValueError(f"Unpacked size mismatch: {unpacked_sz} != {expected_uncomp}")
    out = bytearray()
    pos = 8
    end = min(len(dec), packed_sz)
    while pos < end and len(out) < unpacked_sz:
        flags = dec[pos]
        pos += 1
        for bit in range(8):
            if pos >= end or len(out) >= unpacked_sz:
                break
            if flags & (1 << bit):
                out.append(dec[pos])
                pos += 1
            else:
                v = struct.unpack_from("<H", dec, pos)[0]
                pos += 2
                length = (v & 0x0F) + 2
                dist = v >> 4
                start = len(out) - dist
                if dist == 0 or start < 0:
                    raise ValueError(f"Invalid LZSS backreference dist={dist} at out={len(out)}")
                for _ in range(length):
                    out.append(out[start])
                    start += 1
    if len(out) != unpacked_sz:
        raise ValueError(f"Decompressed size mismatch: {len(out)} != {unpacked_sz}")
    return bytes(out)


def lzss_compress(data: bytes) -> bytes:
    """
    Fast hash-chain RealLive LZSS compressor + 256-byte XOR encryption.
    Format: <II (packed_size, unpacked_size), then groups of 1 flag byte + 8 items.
    Bit=1: 1 literal byte.
    Bit=0: uint16 LE ((dist << 4) | (length - 2)), where 1 <= dist <= 4095, 2 <= length <= 17.
    """
    n = len(data)
    out = bytearray(8)  # placeholder for packed_size, unpacked_size
    pos = 0
    # Hash table mapping 2-byte (or 3-byte) prefix -> list of recent positions
    # Using a simple dict of 2-byte keys with bounded chain length is fast in Python.
    heads: Dict[bytes, List[int]] = {}
    max_dist = 4095
    max_len = 17
    max_chain = 32

    while pos < n:
        flag_pos = len(out)
        out.append(0)
        flags = 0
        for bit in range(8):
            if pos >= n:
                break
            best_len = 0
            best_dist = 0
            if pos + 2 <= n:
                key = data[pos : pos + 2]
                chain = heads.get(key)
                if chain:
                    limit = max(0, pos - max_dist)
                    # Search newest matches first
                    checked = 0
                    for idx in range(len(chain) - 1, -1, -1):
                        cand = chain[idx]
                        if cand < limit:
                            # Prune stale entries
                            del chain[: idx + 1]
                            break
                        checked += 1
                        if checked > max_chain:
                            break
                        # Compute match length (allowing RLE overlap)
                        ml = 0
                        max_m = min(max_len, n - pos)
                        while ml < max_m and data[cand + ml] == data[pos + ml]:
                            ml += 1
                        if ml > best_len:
                            best_len = ml
                            best_dist = pos - cand
                            if best_len == max_len:
                                break
            if best_len >= 3:  # 3+ bytes always saves space (2 bytes vs 3+ bytes)
                val = (best_dist << 4) | (best_len - 2)
                out.extend(struct.pack("<H", val))
                # Update hash table for all skipped positions
                end_p = min(pos + best_len, n - 1)
                for p in range(pos, end_p):
                    k = data[p : p + 2]
                    c = heads.get(k)
                    if c is None:
                        heads[k] = [p]
                    else:
                        c.append(p)
                        if len(c) > 128:
                            del c[:64]
                pos += best_len
            else:
                flags |= 1 << bit
                out.append(data[pos])
                if pos + 2 <= n:
                    k = data[pos : pos + 2]
                    c = heads.get(k)
                    if c is None:
                        heads[k] = [pos]
                    else:
                        c.append(pos)
                        if len(c) > 128:
                            del c[:64]
                pos += 1
        out[flag_pos] = flags

    packed_sz = len(out)
    struct.pack_into("<II", out, 0, packed_sz, n)
    return xor_crypt(bytes(out))


# ---------------------------------------------------------------------------
# Seen.txt archive reader / writer
# ---------------------------------------------------------------------------

class SeenArchive:
    NUM_SLOTS = 10000
    INDEX_SIZE = NUM_SLOTS * 8

    def __init__(self, scenarios: Optional[Dict[int, bytes]] = None):
        self.scenarios: Dict[int, bytes] = dict(scenarios) if scenarios else {}

    @classmethod
    def from_file(cls, path: Path | str) -> "SeenArchive":
        path = Path(path)
        data = path.read_bytes()
        if len(data) < cls.INDEX_SIZE:
            raise ValueError(f"Seen.txt too small: {len(data)}")
        scenarios: Dict[int, bytes] = {}
        for sid in range(cls.NUM_SLOTS):
            off, length = struct.unpack_from("<II", data, sid * 8)
            if length > 0:
                scenarios[sid] = data[off : off + length]
        return cls(scenarios)

    def write(self, path: Path | str) -> None:
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        index = bytearray(self.INDEX_SIZE)
        body = bytearray()
        cur_off = self.INDEX_SIZE
        for sid in sorted(self.scenarios.keys()):
            raw = self.scenarios[sid]
            struct.pack_into("<II", index, sid * 8, cur_off, len(raw))
            body.extend(raw)
            cur_off += len(raw)
        path.write_bytes(bytes(index) + bytes(body))


# ---------------------------------------------------------------------------
# Scenario header + bytecode container
# ---------------------------------------------------------------------------

@dataclass
class Scenario:
    header_version: int  # 0x1d0 (464)
    compiler_version: int  # 10002
    z_minus_one: int  # 0x2c (bytecode offset)
    z_minus_two: int  # 0x30 (bytecode offset)
    entrypoints: List[int]  # 100 uint32 bytecode offsets (0x34..0x1c0)
    header_tail: Tuple[int, int, int]  # 0x1c4..0x1d0
    kidoku: List[int]  # int32 table
    dramatis: List[bytes]  # raw NUL-terminated strings (without length prefix)
    extra_gap: bytes  # bytes between dramatis and data_offset (e.g. RLdev metadata)
    bytecode: bytes

    @classmethod
    def parse_raw(cls, raw: bytes) -> "Scenario":
        hdr_ver, comp_ver = struct.unpack_from("<II", raw, 0)
        if hdr_ver != 0x1D0 or comp_ver != 10002:
            raise ValueError(f"Unsupported scenario header: ver=0x{hdr_ver:x} comp={comp_ver}")
        k_off, k_cnt, k_sz = struct.unpack_from("<III", raw, 0x08)
        d_off, d_cnt, d_sz = struct.unpack_from("<III", raw, 0x14)
        data_off, uncomp_sz, comp_sz = struct.unpack_from("<III", raw, 0x20)
        z1, z2 = struct.unpack_from("<II", raw, 0x2C)
        entrypoints = list(struct.unpack_from("<100I", raw, 0x34))
        tail = struct.unpack_from("<3I", raw, 0x1C4)
        kidoku = list(struct.unpack_from(f"<{k_cnt}i", raw, k_off))

        # Parse dramatis personae
        dramatis: List[bytes] = []
        p = d_off
        d_end = d_off + d_sz
        for _ in range(d_cnt):
            slen = struct.unpack_from("<I", raw, p)[0]
            p += 4
            dramatis.append(raw[p : p + slen])
            p += slen
        if p != d_end:
            raise ValueError(f"Dramatis parse mismatch: {p} != {d_end}")

        extra_gap = raw[d_end:data_off]
        bytecode = lzss_decompress(raw[data_off : data_off + comp_sz], expected_uncomp=uncomp_sz)
        return cls(
            header_version=hdr_ver,
            compiler_version=comp_ver,
            z_minus_one=z1,
            z_minus_two=z2,
            entrypoints=entrypoints,
            header_tail=tail,
            kidoku=kidoku,
            dramatis=dramatis,
            extra_gap=extra_gap,
            bytecode=bytecode,
        )

    def to_raw(self) -> bytes:
        k_off = 0x1D0
        k_cnt = len(self.kidoku)
        k_sz = k_cnt * 4
        kidoku_bytes = struct.pack(f"<{k_cnt}i", *self.kidoku) if k_cnt else b""

        d_off = k_off + k_sz
        d_cnt = len(self.dramatis)
        dram_buf = bytearray()
        for entry in self.dramatis:
            dram_buf.extend(struct.pack("<I", len(entry)))
            dram_buf.extend(entry)
        d_sz = len(dram_buf)

        data_off = d_off + d_sz + len(self.extra_gap)
        comp = lzss_compress(self.bytecode)
        uncomp_sz = len(self.bytecode)
        comp_sz = len(comp)

        hdr = bytearray(0x1D0)
        struct.pack_into(
            "<IIIIIIIIIIIII",
            hdr,
            0x00,
            self.header_version,
            self.compiler_version,
            k_off,
            k_cnt,
            k_sz,
            d_off,
            d_cnt,
            d_sz,
            data_off,
            uncomp_sz,
            comp_sz,
            self.z_minus_one,
            self.z_minus_two,
        )
        struct.pack_into("<100I", hdr, 0x34, *self.entrypoints)
        struct.pack_into("<3I", hdr, 0x1C4, *self.header_tail)

        return bytes(hdr) + kidoku_bytes + bytes(dram_buf) + self.extra_gap + comp


# ---------------------------------------------------------------------------
# Bytecode instruction parser (exact, tracks all 4-byte jump targets)
# ---------------------------------------------------------------------------

@dataclass
class Instruction:
    offset: int
    kind: str  # LINE, KIDOKU, COMMA, EXPR, FUNC, TEXT, PAD, EOF
    raw: bytes
    # For FUNC:
    op_type: int = 0
    op_module: int = 0
    op_code: int = 0
    argc: int = 0
    overload: int = 0
    # Relative offsets within `self.raw` where 4-byte uint32 bytecode targets live:
    jump_rel_offsets: List[int] = field(default_factory=list)
    # Optional label name for patching/assembling:
    label: Optional[str] = None
    # Optional symbolic jump targets (same length as jump_rel_offsets when used):
    jump_labels: Optional[List[str]] = None

    @property
    def end(self) -> int:
        return self.offset + len(self.raw)

    def get_jump_targets(self) -> List[int]:
        return [struct.unpack_from("<I", self.raw, rel)[0] for rel in self.jump_rel_offsets]

    def with_remapped_jumps(self, new_targets: Sequence[int]) -> "Instruction":
        if len(new_targets) != len(self.jump_rel_offsets):
            raise ValueError("Jump target count mismatch")
        if not self.jump_rel_offsets:
            return self
        buf = bytearray(self.raw)
        for rel, tgt in zip(self.jump_rel_offsets, new_targets):
            struct.pack_into("<I", buf, rel, tgt)
        return Instruction(
            offset=self.offset,
            kind=self.kind,
            raw=bytes(buf),
            op_type=self.op_type,
            op_module=self.op_module,
            op_code=self.op_code,
            argc=self.argc,
            overload=self.overload,
            jump_rel_offsets=list(self.jump_rel_offsets),
            label=self.label,
            jump_labels=list(self.jump_labels) if self.jump_labels else None,
        )


def _skip_int_expr(bc: bytes, pos: int) -> int:
    """Parse a RealLive integer expression starting at pos, returning new pos."""
    n = len(bc)

    def skip_term(p: int) -> int:
        if p >= n:
            raise ValueError(f"Unexpected EOF in expr term at {p}")
        b = bc[p]
        if b == 0x24:  # '$'
            if p + 1 >= n:
                raise ValueError(f"Truncated $ at {p}")
            bank = bc[p + 1]
            if bank == 0xFF:
                return p + 6  # $ + 0xff + int32
            if bank == 0xC8:
                return p + 2  # store register
            # variable: $ + bank + [ expr ]
            p += 2
            if p >= n or bc[p] != 0x5B:  # '['
                raise ValueError(f"Expected '[' after var bank 0x{bank:02x} at {p}")
            p = _skip_int_expr(bc, p + 1)
            if p >= n or bc[p] != 0x5D:  # ']'
                raise ValueError(f"Expected ']' at {p}, got 0x{bc[p]:02x}")
            return p + 1
        elif b == 0x5C:  # '\' unary operator
            return skip_term(p + 2)
        elif b == 0x28:  # '('
            p = _skip_int_expr(bc, p + 1)
            if p >= n or bc[p] != 0x29:  # ')'
                raise ValueError(f"Expected ')' in expr at {p}")
            return p + 1
        else:
            raise ValueError(f"Unexpected byte 0x{b:02x} in expr term at {p}")

    pos = skip_term(pos)
    while pos < n and bc[pos] == 0x5C:  # '\' binary/assign operator
        pos = skip_term(pos + 2)
    return pos


def _skip_parens(bc: bytes, pos: int) -> int:
    """Skip a balanced '(...)' parameter list starting at '('."""
    n = len(bc)
    if pos >= n or bc[pos] != 0x28:
        raise ValueError(f"Expected '(' at {pos}")
    depth = 0
    in_quote = False
    while pos < n:
        b = bc[pos]
        if in_quote:
            if b == 0x5C:  # '\' escape
                pos += 2
                continue
            elif b == 0x22:  # '"'
                in_quote = False
                pos += 1
                continue
            elif is_sjis_lead(b):
                pos += 2
                continue
            else:
                pos += 1
                continue
        else:
            if b == 0x22:  # '"'
                in_quote = True
                pos += 1
            elif b == 0x24 and pos + 1 < n and bc[pos + 1] == 0xFF:
                # 4-byte int literal can contain any byte!
                pos += 6
            elif b == 0x5C:
                # RealLive expression operator (e.g. \( is ==, \) is !=)
                pos += 2
            elif b == 0x28:  # '('
                depth += 1
                pos += 1
            elif b == 0x29:  # ')'
                depth -= 1
                pos += 1
                if depth == 0:
                    return pos
            elif is_sjis_lead(b):
                pos += 2
            else:
                pos += 1
    raise ValueError("Unclosed '(' in parameter list")


def _skip_braces(bc: bytes, pos: int) -> int:
    """Skip a balanced '{...}' block (e.g. select options) starting at '{'."""
    n = len(bc)
    if pos >= n or bc[pos] != 0x7B:
        raise ValueError(f"Expected '{{' at {pos}")
    depth = 0
    in_quote = False
    while pos < n:
        b = bc[pos]
        if in_quote:
            if b == 0x5C:
                pos += 2
                continue
            elif b == 0x22:
                in_quote = False
                pos += 1
                continue
            elif is_sjis_lead(b):
                pos += 2
                continue
            else:
                pos += 1
                continue
        else:
            if b == 0x22:
                in_quote = True
                pos += 1
            elif b == 0x24 and pos + 1 < n and bc[pos + 1] == 0xFF:
                pos += 6
            elif b == 0x5C:
                # RealLive expression operator
                pos += 2
            elif b == 0x0A or b == 0x21 or b == 0x40:
                # Debug line or kidoku inside select block: 3 bytes (payload can contain '{' or '}'!)
                pos += 3
            elif b == 0x7B:  # '{'
                depth += 1
                pos += 1
            elif b == 0x7D:  # '}'
                depth -= 1
                pos += 1
                if depth == 0:
                    return pos
            elif is_sjis_lead(b):
                pos += 2
            else:
                pos += 1
    raise ValueError("Unclosed '{' in select block")


def _skip_textout(bc: bytes, pos: int) -> int:
    """Skip a textout instruction."""
    n = len(bc)
    in_quote = False
    stop_bytes = {0x00, 0x0A, 0x21, 0x23, 0x24, 0x2C, 0x40, 0xFF}
    while pos < n:
        b = bc[pos]
        if in_quote:
            if b == 0x5C:
                pos += 2
                continue
            elif b == 0x22:
                in_quote = False
                pos += 1
                continue
            elif is_sjis_lead(b):
                pos += 2
                continue
            else:
                pos += 1
                continue
        else:
            if b in stop_bytes:
                return pos
            elif b == 0x22:
                in_quote = True
                pos += 1
            elif b == 0x5C:
                # Escape in unquoted text (e.g. \n or \")
                pos += 2
            elif is_sjis_lead(b):
                pos += 2
            else:
                pos += 1
    return pos


def parse_bytecode(bc: bytes) -> List[Instruction]:
    """Parse decompressed RealLive v10002 bytecode into exact Instructions."""
    n = len(bc)
    pos = 0
    insns: List[Instruction] = []

    while pos < n:
        start = pos
        b = bc[pos]

        if b == 0x00:
            insns.append(Instruction(start, "EOF", bc[pos : pos + 1]))
            pos += 1
        elif b == 0xFF:
            # Padding / halt bytes (usually 32 x 0xff before final 0x00)
            while pos < n and bc[pos] == 0xFF:
                pos += 1
            insns.append(Instruction(start, "PAD", bc[start:pos]))
        elif b == 0x0A:
            insns.append(Instruction(start, "LINE", bc[pos : pos + 3]))
            pos += 3
        elif b in (0x21, 0x40):
            insns.append(Instruction(start, "KIDOKU", bc[pos : pos + 3]))
            pos += 3
        elif b == 0x2C:
            insns.append(Instruction(start, "COMMA", bc[pos : pos + 1]))
            pos += 1
        elif b == 0x24:
            pos = _skip_int_expr(bc, pos)
            insns.append(Instruction(start, "EXPR", bc[start:pos]))
        elif b == 0x23:
            if pos + 8 > n:
                raise ValueError(f"Truncated '#' function header at {pos}")
            op_type = bc[pos + 1]
            op_module = bc[pos + 2]
            op_code = struct.unpack_from("<H", bc, pos + 3)[0]
            argc = struct.unpack_from("<H", bc, pos + 5)[0]
            overload = bc[pos + 7]
            pos += 8
            jump_rels: List[int] = []

            if op_type == 0 and op_module == 1:
                if op_code in (0, 5):  # goto, gosub
                    jump_rels.append(pos - start)
                    pos += 4
                elif op_code in (1, 2, 6, 7):  # goto_if, goto_unless, gosub_if, gosub_unless
                    pos = _skip_parens(bc, pos)
                    jump_rels.append(pos - start)
                    pos += 4
                elif op_code in (3, 8):  # goto_on, gosub_on
                    pos = _skip_parens(bc, pos)
                    if pos >= n or bc[pos] != 0x7B:
                        raise ValueError(f"Expected '{{' in goto_on at {pos}")
                    pos += 1
                    for _ in range(argc):
                        jump_rels.append(pos - start)
                        pos += 4
                    if pos >= n or bc[pos] != 0x7D:
                        raise ValueError(f"Expected '}}' in goto_on at {pos}")
                    pos += 1
                elif op_code in (4, 9):  # goto_case, gosub_case
                    pos = _skip_parens(bc, pos)
                    if pos >= n or bc[pos] != 0x7B:
                        raise ValueError(f"Expected '{{' in goto_case at {pos}")
                    pos += 1
                    for _ in range(argc):
                        pos = _skip_parens(bc, pos)
                        jump_rels.append(pos - start)
                        pos += 4
                    if pos >= n or bc[pos] != 0x7D:
                        raise ValueError(f"Expected '}}' in goto_case at {pos}")
                    pos += 1
                elif op_code == 16:  # gosub_with
                    if pos < n and bc[pos] == 0x28:
                        pos = _skip_parens(bc, pos)
                    jump_rels.append(pos - start)
                    pos += 4
                else:
                    if pos < n and bc[pos] == 0x28:
                        pos = _skip_parens(bc, pos)
            elif op_type == 0 and op_module == 5:
                # Module 5: goto/gosub variants in some RealLive versions
                if op_code in (1, 2, 5, 6):
                    if pos < n and bc[pos] == 0x28:
                        pos = _skip_parens(bc, pos)
                    jump_rels.append(pos - start)
                    pos += 4
                elif op_code in (3, 7):
                    pos = _skip_parens(bc, pos)
                    if pos >= n or bc[pos] != 0x7B:
                        raise ValueError(f"Expected '{{' in mod5 goto_on at {pos}")
                    pos += 1
                    for _ in range(argc):
                        jump_rels.append(pos - start)
                        pos += 4
                    if pos >= n or bc[pos] != 0x7D:
                        raise ValueError(f"Expected '}}' in mod5 goto_on at {pos}")
                    pos += 1
                elif op_code in (4, 8):
                    pos = _skip_parens(bc, pos)
                    if pos >= n or bc[pos] != 0x7B:
                        raise ValueError(f"Expected '{{' in mod5 goto_case at {pos}")
                    pos += 1
                    for _ in range(argc):
                        pos = _skip_parens(bc, pos)
                        jump_rels.append(pos - start)
                        pos += 4
                    if pos >= n or bc[pos] != 0x7D:
                        raise ValueError(f"Expected '}}' in mod5 goto_case at {pos}")
                    pos += 1
                else:
                    if pos < n and bc[pos] == 0x28:
                        pos = _skip_parens(bc, pos)
            elif op_type == 0 and op_module == 2:
                # Select module
                if pos < n and bc[pos] == 0x28:
                    pos = _skip_parens(bc, pos)
                if pos < n and bc[pos] == 0x7B:
                    pos = _skip_braces(bc, pos)
            else:
                if pos < n and bc[pos] == 0x28:
                    pos = _skip_parens(bc, pos)

            insns.append(
                Instruction(
                    offset=start,
                    kind="FUNC",
                    raw=bc[start:pos],
                    op_type=op_type,
                    op_module=op_module,
                    op_code=op_code,
                    argc=argc,
                    overload=overload,
                    jump_rel_offsets=jump_rels,
                )
            )
        else:
            pos = _skip_textout(bc, pos)
            if pos == start:
                raise ValueError(f"Zero-length textout at {pos}: byte=0x{b:02x}")
            insns.append(Instruction(start, "TEXT", bc[start:pos]))

    return insns


def validate_instructions(sc: Scenario, insns: List[Instruction]) -> List[str]:
    """Validate that all entrypoints, z_minus_one/two, and jump targets land on instruction boundaries."""
    errors: List[str] = []
    valid_offsets = {ins.offset for ins in insns}
    total_len = sum(len(ins.raw) for ins in insns)
    if total_len != len(sc.bytecode):
        errors.append(f"Total instruction length {total_len} != bytecode length {len(sc.bytecode)}")

    if sc.z_minus_one not in valid_offsets and sc.z_minus_one != len(sc.bytecode):
        errors.append(f"z_minus_one={sc.z_minus_one} not on instruction boundary")
    if sc.z_minus_two not in valid_offsets and sc.z_minus_two != len(sc.bytecode):
        errors.append(f"z_minus_two={sc.z_minus_two} not on instruction boundary")
    for idx, ep in enumerate(sc.entrypoints):
        if ep not in valid_offsets:
            errors.append(f"entrypoint[{idx}]={ep} not on instruction boundary")

    for ins in insns:
        for tgt in ins.get_jump_targets():
            if tgt not in valid_offsets:
                errors.append(
                    f"Jump target {tgt} from insn at {ins.offset} "
                    f"(mod={ins.op_module} op={ins.op_code}) not on instruction boundary"
                )
    return errors


# ---------------------------------------------------------------------------
# Relocating reassembler (recalculates ALL jumps, entrypoints, z1/z2)
# ---------------------------------------------------------------------------

def assemble_scenario(
    sc: Scenario,
    new_insns: List[Instruction],
    orig_offset_map: Dict[int, int],
) -> Scenario:
    """
    Reassemble `new_insns` into a new Scenario, recalculating:
    - All 4-byte jump/call/goto_on/goto_case targets (using either symbolic
      `jump_labels` or `orig_offset_map` from old bytecode offsets -> new offsets)
    - Header `z_minus_one`, `z_minus_two`, and all 100 `entrypoints`

    `orig_offset_map` maps original instruction offset -> new instruction offset.
    Any instruction with `ins.label` also registers its new offset in `label_map`.
    """
    # Pass 1: compute new offsets and build label_map
    cur = 0
    label_map: Dict[str, int] = {}
    new_offsets: List[int] = []
    for ins in new_insns:
        new_offsets.append(cur)
        if ins.label is not None:
            if ins.label in label_map:
                raise ValueError(f"Duplicate label: {ins.label}")
            label_map[ins.label] = cur
        cur += len(ins.raw)

    # Pass 2: patch all jump targets
    out = bytearray()
    for ins, new_off in zip(new_insns, new_offsets):
        if ins.jump_rel_offsets:
            if ins.jump_labels is not None:
                targets = [label_map[lbl] for lbl in ins.jump_labels]
            else:
                old_targets = ins.get_jump_targets()
                targets = []
                for ot in old_targets:
                    if ot not in orig_offset_map:
                        raise KeyError(
                            f"Original jump target {ot} (from old off {ins.offset}) missing in orig_offset_map"
                        )
                    targets.append(orig_offset_map[ot])
            patched = ins.with_remapped_jumps(targets)
            out.extend(patched.raw)
        else:
            out.extend(ins.raw)

    def remap_hdr_off(old_off: int) -> int:
        if old_off in orig_offset_map:
            return orig_offset_map[old_off]
        raise KeyError(f"Header offset {old_off} missing in orig_offset_map")

    return Scenario(
        header_version=sc.header_version,
        compiler_version=sc.compiler_version,
        z_minus_one=remap_hdr_off(sc.z_minus_one),
        z_minus_two=remap_hdr_off(sc.z_minus_two),
        entrypoints=[remap_hdr_off(ep) for ep in sc.entrypoints],
        header_tail=sc.header_tail,
        kidoku=list(sc.kidoku),
        dramatis=list(sc.dramatis),
        extra_gap=sc.extra_gap,
        bytecode=bytes(out),
    )


# ---------------------------------------------------------------------------
# Helpers to construct native Steam RealLive bytecode instructions
# ---------------------------------------------------------------------------

def make_int_lit(val: int) -> bytes:
    return b"\x24\xff" + struct.pack("<i", val)


def make_var_ref(bank: int, idx: int) -> bytes:
    return bytes([0x24, bank, 0x5B]) + make_int_lit(idx) + b"\x5D"


def make_assign_const(bank: int, idx: int, val: int) -> Instruction:
    raw = make_var_ref(bank, idx) + b"\x5C\x1E" + make_int_lit(val)
    return Instruction(offset=-1, kind="EXPR", raw=raw)


def make_goto(label: str) -> Instruction:
    raw = b"#\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    return Instruction(
        offset=-1,
        kind="FUNC",
        raw=raw,
        op_type=0,
        op_module=1,
        op_code=0,
        argc=0,
        overload=0,
        jump_rel_offsets=[8],
        jump_labels=[label],
    )


def make_goto_if_eq_store(val: int, label: str) -> Instruction:
    # goto_if(store == val) -> # 00 01 0100 0000 00 ( $\xc8 \ (0x28 ==) $\xff<val> ) <4-byte target>
    cond = b"\x28\x24\xC8\x5C\x28" + make_int_lit(val) + b"\x29"
    hdr = b"#\x00\x01\x01\x00\x00\x00\x00"
    raw = hdr + cond + b"\x00\x00\x00\x00"
    return Instruction(
        offset=-1,
        kind="FUNC",
        raw=raw,
        op_type=0,
        op_module=1,
        op_code=1,
        argc=0,
        overload=0,
        jump_rel_offsets=[len(hdr) + len(cond)],
        jump_labels=[label],
    )


def make_goto_if_var_eq(bank: int, idx: int, val: int, label: str) -> Instruction:
    cond = b"\x28" + make_var_ref(bank, idx) + b"\x5C\x28" + make_int_lit(val) + b"\x29"
    hdr = b"#\x00\x01\x01\x00\x00\x00\x00"
    raw = hdr + cond + b"\x00\x00\x00\x00"
    return Instruction(
        offset=-1,
        kind="FUNC",
        raw=raw,
        op_type=0,
        op_module=1,
        op_code=1,
        argc=0,
        overload=0,
        jump_rel_offsets=[len(hdr) + len(cond)],
        jump_labels=[label],
    )


def make_goto_on_store(labels: List[str]) -> Instruction:
    # goto_on(store) { L0, L1, ... }
    # Note: RealLive goto_on is 0-indexed! (select returns 0, 1, 2, ...)
    argc = len(labels)
    hdr = struct.pack("<BBBHHB", 0x23, 0, 1, 3, argc, 0)
    cond = b"\x28\x24\xC8\x29\x7B"
    base = len(hdr) + len(cond)
    rels = [base + 4 * i for i in range(argc)]
    raw = hdr + cond + (b"\x00\x00\x00\x00" * argc) + b"\x7D"
    return Instruction(
        offset=-1,
        kind="FUNC",
        raw=raw,
        op_type=0,
        op_module=1,
        op_code=3,
        argc=argc,
        overload=0,
        jump_rel_offsets=rels,
        jump_labels=list(labels),
    )


if __name__ == "__main__":
    import sys

    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    import paths

    steam_path = paths.STEAM_DIR / "Seen.txt"
    orig_path = paths.PC2005_DIR / "Seen.txt"

    print("Testing Steam Seen.txt (all 183 scenarios)...")
    arc_steam = SeenArchive.from_file(steam_path)
    print(f"  Loaded {len(arc_steam.scenarios)} scenarios.")
    fail_cnt = 0
    for sid, raw in sorted(arc_steam.scenarios.items()):
        try:
            sc = Scenario.parse_raw(raw)
            insns = parse_bytecode(sc.bytecode)
            errs = validate_instructions(sc, insns)
            if errs:
                print(f"  [FAIL] Steam SEEN{sid:04d}: {errs[:3]}")
                fail_cnt += 1
        except Exception as e:
            print(f"  [ERR]  Steam SEEN{sid:04d}: {e}")
            fail_cnt += 1
    print(f"  Steam parse+validate complete: {len(arc_steam.scenarios) - fail_cnt}/{len(arc_steam.scenarios)} passed.")

    print("Testing 2005 Seen.txt (7 target scenarios)...")
    arc_2005 = SeenArchive.from_file(orig_path)
    for sid in [628, 629, 630, 701, 702, 814, 5007]:
        sc = Scenario.parse_raw(arc_2005.scenarios[sid])
        insns = parse_bytecode(sc.bytecode)
        errs = validate_instructions(sc, insns)
        status = "OK" if not errs else f"FAIL: {errs[:3]}"
        print(f"  2005 SEEN{sid:04d}: {len(insns)} insns, {len(sc.bytecode)} bytes -> {status}")

    print("Testing unmodified no-op round-trip on Steam SEEN0629...")
    sc629 = Scenario.parse_raw(arc_steam.scenarios[629])
    insns629 = parse_bytecode(sc629.bytecode)
    orig_map = {ins.offset: ins.offset for ins in insns629}
    rebuilt = assemble_scenario(sc629, insns629, orig_map)
    repacked_raw = rebuilt.to_raw()
    reparsed = Scenario.parse_raw(repacked_raw)
    assert reparsed.bytecode == sc629.bytecode, "Decompressed bytecode mismatch!"
    assert reparsed.entrypoints == sc629.entrypoints, "Entrypoints mismatch!"
    assert reparsed.z_minus_one == sc629.z_minus_one, "z_minus_one mismatch!"
    assert reparsed.z_minus_two == sc629.z_minus_two, "z_minus_two mismatch!"
    assert reparsed.kidoku == sc629.kidoku, "Kidoku mismatch!"
    assert reparsed.dramatis == sc629.dramatis, "Dramatis mismatch!"
    print(
        f"  ROUND-TRIP PASSED! orig_raw={len(arc_steam.scenarios[629])}B, "
        f"repacked_raw={len(repacked_raw)}B, decompressed={len(reparsed.bytecode)}B (exact byte-for-byte match!)"
    )
    sys.exit(0 if fail_cnt == 0 else 1)
