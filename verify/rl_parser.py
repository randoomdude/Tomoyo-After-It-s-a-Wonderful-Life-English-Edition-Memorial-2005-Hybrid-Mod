"""Independent RealLive v10002 (0x2712) archive & bytecode parser for verification.

Does NOT import anything from scripter/ or research/.
"""
from __future__ import annotations

import os
import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

# Standard 256-byte RealLive XOR key (verified directly against Steam RealLiveEn.exe @ 0x20fc70)
REALLIVE_XOR_KEY = bytes([
    0x8b, 0xe5, 0x5d, 0xc3, 0xa1, 0xe0, 0x30, 0x44, 0x00, 0x85, 0xc0, 0x74, 0x09, 0x5f, 0x5e, 0x33,
    0xc0, 0x5b, 0x8b, 0xe5, 0x5d, 0xc3, 0x8b, 0x45, 0x0c, 0x85, 0xc0, 0x75, 0x14, 0x8b, 0x55, 0xec,
    0x83, 0xc2, 0x20, 0x52, 0x6a, 0x00, 0xe8, 0xf5, 0x28, 0x01, 0x00, 0x83, 0xc4, 0x08, 0x89, 0x45,
    0x0c, 0x8b, 0x45, 0xe4, 0x6a, 0x00, 0x6a, 0x00, 0x50, 0x53, 0xff, 0x15, 0x34, 0xb1, 0x43, 0x00,
    0x8b, 0x45, 0x10, 0x85, 0xc0, 0x74, 0x05, 0x8b, 0x4d, 0xec, 0x89, 0x08, 0x8a, 0x45, 0xf0, 0x84,
    0xc0, 0x75, 0x78, 0xa1, 0xe0, 0x30, 0x44, 0x00, 0x8b, 0x7d, 0xe8, 0x8b, 0x75, 0x0c, 0x85, 0xc0,
    0x75, 0x44, 0x8b, 0x1d, 0xd0, 0xb0, 0x43, 0x00, 0x85, 0xff, 0x76, 0x37, 0x81, 0xff, 0x00, 0x00,
    0x04, 0x00, 0x6a, 0x00, 0x76, 0x43, 0x8b, 0x45, 0xf8, 0x8d, 0x55, 0xfc, 0x52, 0x68, 0x00, 0x00,
    0x04, 0x00, 0x56, 0x50, 0xff, 0x15, 0x2c, 0xb1, 0x43, 0x00, 0x6a, 0x05, 0xff, 0xd3, 0xa1, 0xe0,
    0x30, 0x44, 0x00, 0x81, 0xef, 0x00, 0x00, 0x04, 0x00, 0x81, 0xc6, 0x00, 0x00, 0x04, 0x00, 0x85,
    0xc0, 0x74, 0xc5, 0x8b, 0x5d, 0xf8, 0x53, 0xe8, 0xf4, 0xfb, 0xff, 0xff, 0x8b, 0x45, 0x0c, 0x83,
    0xc4, 0x04, 0x5f, 0x5e, 0x5b, 0x8b, 0xe5, 0x5d, 0xc3, 0x8b, 0x55, 0xf8, 0x8d, 0x4d, 0xfc, 0x51,
    0x57, 0x56, 0x52, 0xff, 0x15, 0x2c, 0xb1, 0x43, 0x00, 0xeb, 0xd8, 0x8b, 0x45, 0xe8, 0x83, 0xc0,
    0x20, 0x50, 0x6a, 0x00, 0xe8, 0x47, 0x28, 0x01, 0x00, 0x8b, 0x7d, 0xe8, 0x89, 0x45, 0xf4, 0x8b,
    0xf0, 0xa1, 0xe0, 0x30, 0x44, 0x00, 0x83, 0xc4, 0x08, 0x85, 0xc0, 0x75, 0x56, 0x8b, 0x1d, 0xd0,
    0xb0, 0x43, 0x00, 0x85, 0xff, 0x76, 0x49, 0x81, 0xff, 0x00, 0x00, 0x04, 0x00, 0x6a, 0x00, 0x76,
])


@dataclass
class SeenHeader:
    header_size: int
    version: int
    kidoku_off: int
    kidoku_count: int
    kidoku_size: int
    dramatis_off: int
    dramatis_count: int
    dramatis_size: int
    data_off: int
    uncomp_size: int
    comp_size: int
    int_2c: int
    int_30: int
    entrypoints: List[int]
    kidoku_table: List[int]
    dramatis_personae: List[str]
    raw_header: bytes


@dataclass
class Instruction:
    offset: int
    end_offset: int
    kind: str  # 'halt', 'line', 'kidoku', 'entry', 'comma', 'assign', 'func', 'text'
    raw: bytes
    # For func:
    op_type: int = 0
    op_mod: int = 0
    op_code: int = 0
    argc: int = 0
    overload: int = 0
    args_raw: bytes = b""
    jump_targets: List[int] = field(default_factory=list)
    select_choices: List[str] = field(default_factory=list)
    # For text:
    text: str = ""
    # For line / kidoku / entry:
    value: int = 0


class ParseError(Exception):
    pass


def read_seen_index(path: str) -> Dict[int, Tuple[int, int]]:
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 80000:
        raise ParseError(f"Seen.txt too small: {len(data)} bytes")
    index: Dict[int, Tuple[int, int]] = {}
    for i in range(10000):
        off, length = struct.unpack_from("<II", data, i * 8)
        if length > 0:
            index[i] = (off, length)
    return index


def parse_seen_blob(blob: bytes, strict_lzss_eof: bool = True, strict_header: bool = True) -> Tuple[SeenHeader, bytes]:
    if len(blob) < 0x1d0:
        raise ParseError(f"Blob too small for header: {len(blob)}")
    (
        hdr_sz,
        version,
        kidoku_off,
        kidoku_count,
        kidoku_size,
        dramatis_off,
        dramatis_count,
        dramatis_size,
        data_off,
        uncomp_size,
        comp_size,
        int_2c,
        int_30,
    ) = struct.unpack_from("<13I", blob, 0)

    if hdr_sz != 0x1d0:
        raise ParseError(f"Unexpected header_size: {hdr_sz:#x} (expected 0x1d0)")
    if version != 10002:
        raise ParseError(f"Unexpected compiler version: {version} (expected 10002)")
    if kidoku_off != hdr_sz:
        raise ParseError(f"kidoku_off {kidoku_off:#x} != header_size {hdr_sz:#x}")
    if kidoku_size != kidoku_count * 4:
        raise ParseError(f"kidoku_size {kidoku_size} != kidoku_count*4 ({kidoku_count*4})")
    if dramatis_off != kidoku_off + kidoku_size:
        raise ParseError(f"dramatis_off {dramatis_off:#x} != kidoku_end {kidoku_off + kidoku_size:#x}")
    if strict_header:
        if data_off != dramatis_off + dramatis_size:
            raise ParseError(f"data_off {data_off:#x} != dramatis_end {dramatis_off + dramatis_size:#x}")
    else:
        if data_off < dramatis_off + dramatis_size:
            raise ParseError(f"data_off {data_off:#x} < dramatis_end {dramatis_off + dramatis_size:#x}")
    if data_off + comp_size != len(blob):
        raise ParseError(f"data_off({data_off}) + comp_size({comp_size}) != blob_len({len(blob)})")

    # Entrypoints: 100 uint32s at 0x34..0x1c4 (0x34 + 400 = 0x1c4; 0x1c4..0x1d0 is 12 bytes)
    entrypoints = list(struct.unpack_from("<100I", blob, 0x34))

    # Kidoku table
    kidoku_table = list(struct.unpack_from(f"<{kidoku_count}I", blob, kidoku_off))

    # Dramatis personae: dramatis_count entries of (<I len, bytes[len] null-terminated cp932)
    dramatis: List[str] = []
    dpos = dramatis_off
    dend = dramatis_off + dramatis_size
    for idx in range(dramatis_count):
        if dpos + 4 > dend:
            raise ParseError(f"Dramatis personae truncated at entry {idx}")
        slen = struct.unpack_from("<I", blob, dpos)[0]
        dpos += 4
        if dpos + slen > dend:
            raise ParseError(f"Dramatis string {idx} exceeds dramatis_size")
        sbytes = blob[dpos : dpos + slen]
        dpos += slen
        dramatis.append(sbytes.rstrip(b"\x00").decode("cp932", errors="replace"))
    if dpos != dend:
        raise ParseError(f"Dramatis personae trailing bytes: {dpos:#x} != {dend:#x}")

    # Decrypt & LZSS decompress
    raw = bytearray(blob[data_off : data_off + comp_size])
    if len(raw) < 8:
        raise ParseError(f"Compressed payload too small: {len(raw)}")
    for i in range(len(raw)):
        raw[i] ^= REALLIVE_XOR_KEY[i & 0xFF]

    csize, usize = struct.unpack_from("<II", raw, 0)
    if csize != comp_size:
        raise ParseError(f"Inner comp_size {csize} != header comp_size {comp_size}")
    if usize != uncomp_size:
        raise ParseError(f"Inner uncomp_size {usize} != header uncomp_size {uncomp_size}")

    out = bytearray()
    pos = 8
    raw_len = len(raw)
    while len(out) < usize:
        if pos >= raw_len:
            raise ParseError(f"LZSS truncated at pos {pos}, out={len(out)}/{usize}")
        flags = raw[pos]
        pos += 1
        for bit in range(8):
            if len(out) >= usize:
                break
            if flags & (1 << bit):
                if pos >= raw_len:
                    raise ParseError(f"LZSS literal OOB at pos {pos}")
                out.append(raw[pos])
                pos += 1
            else:
                if pos + 2 > raw_len:
                    raise ParseError(f"LZSS backreference OOB at pos {pos}")
                w = raw[pos] | (raw[pos + 1] << 8)
                pos += 2
                count = (w & 0x0F) + 2
                dist = w >> 4
                if dist <= 0 or dist > len(out):
                    raise ParseError(f"LZSS invalid backreference dist={dist} len(out)={len(out)}")
                for _ in range(count):
                    out.append(out[-dist])

    if strict_lzss_eof and pos != raw_len:
        raise ParseError(f"LZSS trailing bytes: consumed {pos} of {raw_len}")

    hdr = SeenHeader(
        header_size=hdr_sz,
        version=version,
        kidoku_off=kidoku_off,
        kidoku_count=kidoku_count,
        kidoku_size=kidoku_size,
        dramatis_off=dramatis_off,
        dramatis_count=dramatis_count,
        dramatis_size=dramatis_size,
        data_off=data_off,
        uncomp_size=uncomp_size,
        comp_size=comp_size,
        int_2c=int_2c,
        int_30=int_30,
        entrypoints=entrypoints,
        kidoku_table=kidoku_table,
        dramatis_personae=dramatis,
        raw_header=blob[:data_off],
    )
    return hdr, bytes(out)


def _is_sjis_lead(b: int) -> bool:
    return (0x81 <= b <= 0x9F) or (0xE0 <= b <= 0xFC)


def _skip_quoted_string(bc: bytes, pos: int) -> int:
    assert bc[pos] == 0x22  # '"'
    pos += 1
    n = len(bc)
    while pos < n:
        b = bc[pos]
        if b == 0x22:
            return pos + 1
        if b == 0x5C:  # backslash escape
            pos += 2
            continue
        if _is_sjis_lead(b):
            pos += 2
            continue
        pos += 1
    raise ParseError("Unterminated quoted string")


def _skip_expr_term(bc: bytes, pos: int) -> int:
    n = len(bc)
    if pos >= n:
        raise ParseError(f"Unexpected EOF in expression term at {pos:#x}")
    b = bc[pos]
    if b == 0x24:  # '$'
        if pos + 1 >= n:
            raise ParseError(f"Truncated '$' at {pos:#x}")
        sub = bc[pos + 1]
        if sub == 0xFF:  # 32-bit int literal
            if pos + 6 > n:
                raise ParseError(f"Truncated int literal at {pos:#x}")
            return pos + 6
        if sub == 0xC8:  # store register
            return pos + 2
        # Variable reference: $ <bank> [ <expr> ]
        if pos + 2 < n and bc[pos + 2] == 0x5B:  # '['
            pos = _skip_expr(bc, pos + 3)
            if pos >= n or bc[pos] != 0x5D:  # ']'
                raise ParseError(f"Expected ']' after var index at {pos:#x}")
            return pos + 1
        raise ParseError(f"Unknown '$' construct 0x{sub:02x} at {pos:#x}")
    elif b == 0x28:  # '('
        pos = _skip_expr(bc, pos + 1)
        if pos >= n or bc[pos] != 0x29:
            raise ParseError(f"Expected ')' in expression at {pos:#x}")
        return pos + 1
    elif b == 0x5C:  # unary operator \ + op
        if pos + 1 >= n:
            raise ParseError(f"Truncated unary op at {pos:#x}")
        op = bc[pos + 1]
        # Unary ops in RealLive expressions: 0x01 (-), 0x02 (+?), 0x07 (~), 0x08 (!), etc.
        return _skip_expr_term(bc, pos + 2)
    else:
        raise ParseError(f"Unexpected byte 0x{b:02x} in expr term at {pos:#x}")


def _skip_expr(bc: bytes, pos: int) -> int:
    """Parse a RealLive expression (sequence of terms separated by '\\' + binop)."""
    n = len(bc)
    pos = _skip_expr_term(bc, pos)
    while pos < n and bc[pos] == 0x5C:  # '\' binary operator
        if pos + 1 >= n:
            raise ParseError(f"Truncated binary op at {pos:#x}")
        # Binary ops are 0x00..0x3d (excluding assignment ops handled outside)
        op = bc[pos + 1]
        if 0x14 <= op <= 0x1E:
            # Assignment op belongs to outer assignment statement
            break
        pos = _skip_expr_term(bc, pos + 2)
    return pos


def _skip_param_list(bc: bytes, pos: int) -> int:
    """Skip a '(' ... ')' parameter list of a function call."""
    assert bc[pos] == 0x28
    pos += 1
    n = len(bc)
    depth = 1
    while pos < n and depth > 0:
        b = bc[pos]
        if b == 0x22:  # '"'
            pos = _skip_quoted_string(bc, pos)
        elif b == 0x24:  # '$'
            if pos + 1 >= n:
                raise ParseError(f"Truncated '$' in params at {pos:#x}")
            sub = bc[pos + 1]
            if sub == 0xFF:
                pos += 6
            elif sub == 0xC8:
                pos += 2
            elif pos + 2 < n and bc[pos + 2] == 0x5B:
                pos = _skip_expr(bc, pos + 3)
                if pos >= n or bc[pos] != 0x5D:
                    raise ParseError(f"Expected ']' in params at {pos:#x}")
                pos += 1
            else:
                raise ParseError(f"Unknown '$' sub 0x{sub:02x} in params at {pos:#x}")
        elif b == 0x5C:  # operator inside expression
            pos += 2
        elif b == 0x28:  # '('
            depth += 1
            pos += 1
        elif b == 0x29:  # ')'
            depth -= 1
            pos += 1
        elif b == 0x61:  # 'a' special parameter prefix in RealLive: 'a' <id> (...) or 'a' <id> <arg>
            # Note: 'a' could also be part of an unquoted identifier/string!
            # In RealLive, unquoted strings can contain ASCII letters/digits/etc.
            # Inside '('...')', balanced parens + quoted strings + '$' literals + SJIS suffice!
            pos += 1
        elif _is_sjis_lead(b):
            pos += 2
        else:
            pos += 1
    if depth != 0:
        raise ParseError(f"Unterminated '(' parameter list")
    return pos


def _parse_select_block(bc: bytes, pos: int) -> Tuple[int, List[str]]:
    """Parse '{' ... '}' block of a select (mod=2) instruction."""
    assert bc[pos] == 0x7B  # '{'
    pos += 1
    n = len(bc)
    choices: List[str] = []
    cur_text = bytearray()

    def flush_choice():
        nonlocal cur_text
        if cur_text:
            raw_s = bytes(cur_text).strip()
            if raw_s:
                choices.append(raw_s.decode("cp932", errors="replace"))
            cur_text = bytearray()

    while pos < n:
        b = bc[pos]
        if b == 0x7D:  # '}'
            flush_choice()
            return pos + 1, choices
        elif b == 0x0A:  # line marker inside select block
            flush_choice()
            pos += 3
        elif b == 0x28:  # condition/effect block ( ... ) before choice text
            # RealLive select option modifiers: (cond) or (cond) <effect_char>
            # Inside '('...')', parse balanced
            pos = _skip_param_list(bc, pos)
            # Optional effect byte or another '('?
            if pos < n and bc[pos] in (0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37):
                # Wait: could be digit in text if no modifier; wait - modifiers start with '(' followed by single char like '0','1','2','3' or '('
                pass
        elif b == 0x22:  # quoted choice string
            end = _skip_quoted_string(bc, pos)
            # Decode unquoted content
            inner = bc[pos + 1 : end - 1]
            cur_text.extend(inner)
            pos = end
        elif b == 0x24:  # dynamic string var in choice e.g. $\x12[...]
            end = _skip_expr_term(bc, pos)
            cur_text.extend(b"<var>")
            pos = end
        elif b == 0x23:  # rare inline opcode inside select (e.g. ruby/color)
            if pos + 8 > n:
                raise ParseError(f"Truncated '#' in select at {pos:#x}")
            pos += 8
            if pos < n and bc[pos] == 0x28:
                pos = _skip_param_list(bc, pos)
        elif _is_sjis_lead(b):
            cur_text.extend(bc[pos : pos + 2])
            pos += 2
        else:
            cur_text.append(b)
            pos += 1
    raise ParseError("Unterminated '{' in select block")


def parse_bytecode(bc: bytes) -> List[Instruction]:
    """Parse RealLive v10002 bytecode instruction-by-instruction to exact EOF."""
    instrs: List[Instruction] = []
    pos = 0
    n = len(bc)

    while pos < n:
        start = pos
        b = bc[pos]

        if b == 0x00:
            pos += 1
            instrs.append(Instruction(start, pos, "halt", bc[start:pos]))

        elif b == 0x0A:
            if pos + 3 > n:
                raise ParseError(f"Truncated line marker at {pos:#x}")
            line_no = struct.unpack_from("<H", bc, pos + 1)[0]
            pos += 3
            instrs.append(Instruction(start, pos, "line", bc[start:pos], value=line_no))

        elif b == 0x40:  # '@' kidoku marker
            if pos + 3 > n:
                raise ParseError(f"Truncated '@' kidoku at {pos:#x}")
            kid = struct.unpack_from("<H", bc, pos + 1)[0]
            pos += 3
            instrs.append(Instruction(start, pos, "kidoku", bc[start:pos], value=kid))

        elif b == 0x21:  # '!' entry/kidoku marker
            if pos + 3 > n:
                raise ParseError(f"Truncated '!' entry at {pos:#x}")
            kid = struct.unpack_from("<H", bc, pos + 1)[0]
            pos += 3
            instrs.append(Instruction(start, pos, "entry", bc[start:pos], value=kid))

        elif b == 0x2C:  # ','
            pos += 1
            instrs.append(Instruction(start, pos, "comma", bc[start:pos]))

        elif b == 0x24:  # '$' assignment expression
            # Parse LHS variable
            pos = _skip_expr_term(bc, pos)
            if pos + 2 > n or bc[pos] != 0x5C:
                raise ParseError(f"Expected '\\' assign op after '$' at {start:#x} (got {bc[pos:pos+4]!r})")
            assign_op = bc[pos + 1]
            if not (0x14 <= assign_op <= 0x1E):
                raise ParseError(f"Unexpected assign op 0x{assign_op:02x} at {pos:#x}")
            pos = _skip_expr(bc, pos + 2)
            instrs.append(Instruction(start, pos, "assign", bc[start:pos]))

        elif b == 0x23:  # '#' function call
            if pos + 8 > n:
                raise ParseError(f"Truncated '#' header at {pos:#x}")
            op_type = bc[pos + 1]
            op_mod = bc[pos + 2]
            op_code, argc = struct.unpack_from("<HH", bc, pos + 3)
            overload = bc[pos + 7]
            pos += 8

            args_start = pos
            jump_targets: List[int] = []
            select_choices: List[str] = []

            # Control flow in type=0, mod=1 (Jmp) or mod=5 (Jmp2? let's check)
            if op_type == 0 and op_mod == 1:
                if op_code in (0, 5):  # goto, gosub
                    if pos + 4 > n:
                        raise ParseError(f"Truncated goto/gosub target at {start:#x}")
                    target = struct.unpack_from("<I", bc, pos)[0]
                    pos += 4
                    jump_targets.append(target)
                elif op_code in (1, 2, 6, 7):  # goto_if, goto_unless, gosub_if, gosub_unless
                    if pos >= n or bc[pos] != 0x28:
                        raise ParseError(f"Expected '(' for conditional jump at {start:#x}")
                    pos = _skip_param_list(bc, pos)
                    if pos + 4 > n:
                        raise ParseError(f"Truncated cond jump target at {start:#x}")
                    target = struct.unpack_from("<I", bc, pos)[0]
                    pos += 4
                    jump_targets.append(target)
                elif op_code in (3, 8):  # goto_on, gosub_on
                    if pos >= n or bc[pos] != 0x28:
                        raise ParseError(f"Expected '(' for goto_on at {start:#x}")
                    pos = _skip_param_list(bc, pos)
                    if pos >= n or bc[pos] != 0x7B:  # '{'
                        raise ParseError(f"Expected '{{' for goto_on at {start:#x}")
                    pos += 1
                    for _ in range(argc):
                        if pos + 4 > n:
                            raise ParseError(f"Truncated goto_on table at {start:#x}")
                        jump_targets.append(struct.unpack_from("<I", bc, pos)[0])
                        pos += 4
                    if pos >= n or bc[pos] != 0x7D:  # '}'
                        raise ParseError(f"Expected '}}' after goto_on table at {start:#x} (got {bc[pos:pos+4]!r})")
                    pos += 1
                elif op_code in (4, 9):  # goto_case, gosub_case
                    if pos >= n or bc[pos] != 0x28:
                        raise ParseError(f"Expected '(' for goto_case at {start:#x}")
                    pos = _skip_param_list(bc, pos)
                    if pos >= n or bc[pos] != 0x7B:
                        raise ParseError(f"Expected '{{' for goto_case at {start:#x}")
                    pos += 1
                    for _ in range(argc):
                        if pos >= n or bc[pos] != 0x28:
                            raise ParseError(f"Expected '(' in goto_case entry at {pos:#x}")
                        pos = _skip_param_list(bc, pos)
                        if pos + 4 > n:
                            raise ParseError(f"Truncated goto_case target at {pos:#x}")
                        jump_targets.append(struct.unpack_from("<I", bc, pos)[0])
                        pos += 4
                    if pos >= n or bc[pos] != 0x7D:
                        raise ParseError(f"Expected '}}' after goto_case at {pos:#x}")
                    pos += 1
                elif op_code == 16:  # gosub_with
                    if pos < n and bc[pos] == 0x28:
                        pos = _skip_param_list(bc, pos)
                    if pos + 4 > n:
                        raise ParseError(f"Truncated gosub_with target at {start:#x}")
                    jump_targets.append(struct.unpack_from("<I", bc, pos)[0])
                    pos += 4
                else:
                    # Other mod=1 functions (ret, farcall, jump, etc.)
                    if pos < n and bc[pos] == 0x28:
                        pos = _skip_param_list(bc, pos)

            elif op_type == 0 and op_mod == 5:
                # Module 5: also goto/gosub variants (like kidoku/farcall? Let's handle same as mod 1 for 0..9 if needed)
                if op_code in (1, 2, 5, 6, 7):
                    if pos < n and bc[pos] == 0x28:
                        pos = _skip_param_list(bc, pos)
                    if op_code in (1, 2, 5, 6, 7):
                        # Check if followed by 4-byte offset or normal
                        pass
                if pos < n and bc[pos] == 0x28:
                    pos = _skip_param_list(bc, pos)

            elif op_type == 0 and op_mod == 2:
                # Sel module: select / select_w / select_s / etc.
                if pos < n and bc[pos] == 0x28:
                    pos = _skip_param_list(bc, pos)
                if pos < n and bc[pos] == 0x7B:  # '{'
                    pos, select_choices = _parse_select_block(bc, pos)

            else:
                # Standard function call
                if pos < n and bc[pos] == 0x28:
                    pos = _skip_param_list(bc, pos)

            instrs.append(
                Instruction(
                    offset=start,
                    end_offset=pos,
                    kind="func",
                    raw=bc[start:pos],
                    op_type=op_type,
                    op_mod=op_mod,
                    op_code=op_code,
                    argc=argc,
                    overload=overload,
                    args_raw=bc[args_start:pos],
                    jump_targets=jump_targets,
                    select_choices=select_choices,
                )
            )

        else:
            # Textout element (quoted string or bare text until control byte)
            out_bytes = bytearray()
            while pos < n:
                c = bc[pos]
                if c in (0x00, 0x0A, 0x21, 0x23, 0x24, 0x40):
                    break
                if c == 0x22:  # quoted text
                    end = _skip_quoted_string(bc, pos)
                    out_bytes.extend(bc[pos + 1 : end - 1])
                    pos = end
                elif _is_sjis_lead(c):
                    if pos + 2 > n:
                        raise ParseError(f"Truncated SJIS in text at {pos:#x}")
                    out_bytes.extend(bc[pos : pos + 2])
                    pos += 2
                else:
                    out_bytes.append(c)
                    pos += 1
            if pos == start:
                raise ParseError(f"Zero-length textout at {pos:#x} (byte 0x{b:02x})")
            instrs.append(
                Instruction(
                    offset=start,
                    end_offset=pos,
                    kind="text",
                    raw=bc[start:pos],
                    text=bytes(out_bytes).decode("cp932", errors="replace"),
                )
            )

    return instrs
