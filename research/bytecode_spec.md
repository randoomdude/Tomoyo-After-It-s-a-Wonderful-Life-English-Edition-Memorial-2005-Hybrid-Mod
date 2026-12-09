# Steam `RealLiveEn.exe` v10002 (`0x2712`) Bytecode Specification

## 1. `Seen.txt` Archive & Checksum Verification
- **Index Table**: `10,000 × 8-byte` little-endian `(offset: uint32, length: uint32)` at `0x00000..0x13880`. Empty scenarios have `length == 0`.
  - Steam `Seen.txt`: `183` scenarios (`SEEN0001..SEEN9900`).
  - 2005 `Seen.txt`: `177` scenarios (`SEEN0628..SEEN9072`).
- **Checksum / Signature**: **None**. `RealLiveEn.exe` does NOT perform any CRC, MD5/SHA, or signature check on `Seen.txt` or individual scenario blobs. It also supports loose `Seen%04d.txt` files.
- **Encryption & Compression**:
  - `blob[data_off:]` is XORed with the 256-byte `RL_XOR_KEY[i & 0xFF]` (embedded in `RealLiveEn.exe` at `0x20FC70`, identical in 2005 `RealLive.exe` at `0x1B0988`).
  - Decrypted payload begins with `<II(comp_size, uncomp_size)`, followed by RealLive LZSS (`flags` byte LSB-first; bit `1` = literal byte; bit `0` = 2-byte LE `w`, `count = (w & 0xF) + 2`, `dist = w >> 4`).

## 2. Scenario Blob Header (`0x00..data_off`)
All integers are little-endian `uint32`:
- `0x00`: `0x1d0` (fixed header size)
- `0x04`: `10002` (`0x2712`, RealLive version)
- `0x08`: `kidoku_off` (`0x1d0`)
- `0x0C`: `kidoku_count` (number of `!` kidoku entries)
- `0x10`: `kidoku_bytes` (`kidoku_count * 4`)
- `0x14`: `dramatis_off` (`0x1d0 + kidoku_bytes`)
- `0x18`: `dramatis_count` (number of speaker strings)
- `0x1C`: `dramatis_bytes`
- `0x20`: `data_off` (`dramatis_off + dramatis_bytes`, start of encrypted payload)
- `0x24`: `uncomp_size`
- `0x28`: `comp_size`
- `0x2C..0x1CF`: `105 × uint32` table (`entrypoints[0..99]` at `0x2C..0x1BB`; unused entries hold `0x0f` or `0x00`; offsets are relative to decompressed bytecode start `0x0000`).
- **Kidoku Table** (`0x1d0..dramatis_off`): `kidoku_count × uint32` bytecode offsets (or line-table offsets) corresponding to `! <uint16 kidoku_idx>` markers. **Must be updated** when inserting/removing bytecode before any `!` marker.
- **Dramatis Personae** (`dramatis_off..data_off`): `dramatis_count` entries of `<uint32 len><CP932 bytes + \x00>`.

## 3. Native Steam Text & Speaker Names
Steam `RealLiveEn.exe` does **not** load `rlBabel.dll` (and has no `rlBabel` references). Text is encoded natively in CP932/ASCII:
- **Line Marker**: `0x0a <uint16 line_no>` (3 bytes).
- **Kidoku Marker**: `0x21 <uint16 kidoku_idx>` (3 bytes).
- **Textout Prefix (`@`)**: `0x40 <uint16 text_idx>` (e.g. `@\x01\x00`, `@\x02\x00`).
- **Narration**:
  ```
  40 <u16>  22 <CP932 text> 22  23 00 03 11 00 00 00 00
  ```
  i.e. `@\x01\x00"Narration text"#\x00\x03\x11\x00\x00\x00\x00` (`(0, 3, 17)` = pause/click-wait).
- **Spoken Dialogue with Speaker Name**:
  Uses full-width Japanese brackets `【` (`0x81 0x79`) and `】` (`0x81 0x7a`) around a quoted speaker name, immediately followed by a quoted dialogue string (escaped inner quotes `\"` for spoken quotes):
  ```
  40 <u16>  81 79 22 <Speaker> 22 81 7a 22 <Text> 22  23 00 03 11 00 00 00 00
  ```
  Example from Steam `SEEN0629`:
  `@\x01\x00【"Tomoya"】"\"...hm?\""#\x00\x03\x11\x00\x00\x00\x00`

## 4. Choice Prompt (`select`) Encoding (from Steam `SEEN0630`)
Extracted directly from Steam `SEEN0630` at `0x5591..0x5663`:
```
23 01 1f 01 00 00 00 00                          # CALL (1, 31, 1) - select window prep
40 85 00                                         # @\x85\x00
23 00 02 01 00 03 00 00                          # CALL (0, 2, 1, argc=3, ov=0) - select
7b                                               # '{'
  0a 1e 01 "Single-phase commutated series-wound motor"
  0a 1f 01 "Wound rotor three-phase induction motor"
  0a 20 01 "Electromagnetic synchronous motor"
  0a 21 01
7d                                               # '}'
24 05 5b 24 ff b0 04 00 00 5d 5c 1e 24 c8        # $05[1200] = $store  (0-based index: 0, 1, 2)
23 01 1f 01 00 00 00 00                          # CALL (1, 31, 1)
23 00 01 02 00 00 00 00 (24 05 5b 24 ff b0 04 00 00 5d 5c 28 00) <u32 target>  # goto_unless($05[1200] == 0)
```
- `select` is `#\x00\x02\x01\x00<argc:u16>\x00{ ... }` and returns the 0-based choice index (`0..argc-1`) in `$store` (`\x24\xc8`).
- Each option inside `{ ... }` is preceded by `\n <u16 line_no>` (`0x0a ...`) and quoted `"Option text"`.

## 5. `koePlay`, BGM, SFX, CG Load/Fade
- **`koePlay`**: `#\x01\x17\x00\x00\x02\x00\x01($\xff<koe_id:i32>$\xff<char_id:i32>)` — `(1, 23, 0, argc=2, ov=1)`.
  - `char_id`: `0`=Tomoyo, `1`=Takafumi, `2`=Kanako, `3`=Tomo, `4`=Other, `5`=Tomoya (Steam-only).
  - `koe_id` mapping: `bank = koe_id // 100000` -> `koe\z%04d.nwk`, `clip_id = koe_id % 100000` (`0..99999`).
  - **High `koe_id`s & `z9xxx.nwk` support**: Confirmed in `RealLiveEn.exe` (`z%04d %05d` format strings) and Steam `koe\` (`z9010.nwk..z9050.nwk` exist; `z7029` uses `clip_id=90010`; `z0629..z5007` only use `12..50599`). Placing new 2005 clips at `60000..99999` inside `z0629..z5007` (sorted ascending by `clip_id`) is 100% supported.
- **BGM**:
  - Play: `#\x01\x14\x00\x00\x01\x00\x00(<BGM_NAME>)` — `(1, 20, 0)`
  - Fade out: `#\x01\x14\x69\x00\x01\x00\x00($\xff<ms:i32>)` — `(1, 20, 105)`
- **SFX (`.wav`)**:
  - Play: `#\x01\x15\x00\x00\x01\x00\x00(<WAV_NAME>)` — `(1, 21, 0)`
  - Also `#\x01\x15\x02\x00\x02\x00\x00(<WAV_NAME>$\xff<ch:i32>)` — `(1, 21, 2)`
- **CG / Background / Sprite Load & Fade**:
  - Tomoyo After uses string registers `$12[1000..1004]` (`strcpy` = `#\x01\x0a\x00\x00\x02\x00\x00($12[idx],<NAME>)`) + state flags `$05[1212..1224]` + `farcall(9050, 0)` / `farcall(9053, 0)` (`#\x00\x01\x0c\x00\x02\x00\x01($\xff<9050|9053>$\xff\x00\x00\x00\x00)`) + `4,210/211/215/216` screen-update helpers.
  - `$12[1000]` = BG/CG (`KURO`, `SIRO`, `BG...`, `CG...`, `HCG...`), `$12[1001..1003]` = character sprites (`NONE` to clear), `$12[1004]` = date/scene banner (`S_DTAxxxx`).

## 6. Jump / Call Target Encodings (4-byte offsets relative to bytecode start `0x0000`)
All offsets are `uint32` LE relative to decompressed bytecode byte `0`:
- `ftype=0, mod=1, op=0` (`goto`) / `op=5` (`gosub`): **NO `(...)` arglist**; 4-byte `target` immediately follows the 8-byte `#` header.
- `ftype=0, mod=1, op=1` (`goto_if`) / `op=2` (`goto_unless`) / `op=6` (`gosub_if`) / `op=7` (`gosub_unless`): `(cond)` arglist followed by 4-byte `target`.
- `ftype=0, mod=1, op=3` (`goto_on`) / `op=8` (`gosub_on`): `(expr){ <argc × uint32 targets> }`.
- `ftype=0, mod=1, op=4` (`goto_case`) / `op=9` (`gosub_case`): `(expr){ (case_expr)<u32 target> ... }`.

## 7. `2005\Seen.txt` `rlBabel` Wrapper Patterns to Strip
Every line of text in `2005\Seen.txt` is wrapped in:
1. `#\x01\x0a\x64\x00\x01\x00\x00($12[1901])` — `rlBabel` init/prep (`mod=10, op=100`)
2. `#\x01\x0a\x00\x00\x02\x00\x00($12[1900], "<raw_text>")` — `strcpy` to `$12[1900]`
3. `#\x00\x01\x05\x00\x00\x00\x00<u32 helper_off>` — `gosub` to the scenario's `rlBabel` dispatcher subroutine at EOF
4. `#\x00\x03\x11\x00\x00\x00\x00` — pause (`(0, 3, 17)`)

**Conversion rules for `<raw_text>`**:
- Strip `\x01<Speaker>\x02` prefix and emit Steam `【"<Speaker>"】"..."` (if absent, emit narration `"..."`).
- Replace `\x08...\x08` with escaped quotes `\"...\"` inside the dialogue string.
- Strip trailing space before closing `"` if desired; harmonize character/place names with Steam (`Okazaki` / `Sakagami` / etc. — check `■ ■` placeholders if any).
- Strip `rlBabel` `###PRINT($12[19xx])` inside `select` if any 2005 choices are ported.
- Remove the `gosub` to `rlBabel_helper` and `#\x01\x0a\x64...` calls completely.
