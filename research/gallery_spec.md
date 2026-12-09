# Phase 2 Gallery & Menu Feasibility Note

## 1. `dat\mode.cgm` (CG Table)
- **Format**: 32-byte header (`"CGTABLE\x00..."`, entry count at `0x10` as `uint32` LE), followed at `0x20` by `RL_XOR_KEY`-encrypted `<II(comp_size, uncomp_size)` + LZSS payload.
- **Records**: Each entry is **36 bytes**: `32B` null-padded CP932 CG name + `uint32` flag index (`0..count-1`).
- **Steam vs 2005**:
  - Steam `mode.cgm`: `69` entries (`0..68`), including Memorial all-ages CGs (`HCG4A..D`, `CG32..CG35`, etc.).
  - 2005 `mode.cgm`: `72` entries (`0..71`), including the 29 missing 18+ / 2005 CGs (`CG17A..B`, `CG18`, `HCG01`, `HCG01Y`, `HCG03A..B`, `HCG04A..E`, `HCG05A..C`, `HCG06A..B`, `HCG07`, `HCG08A..B`, `HCG09A..C`, `HCG10A..B`, `HCG11A..D`).
- **Phase 2 Strategy**: Append the 29 missing 2005 CG entries to Steam's `mode.cgm` at flag indices `69..97` (preserving `0..68` so existing Steam save/global CG unlock flags remain 100% compatible).

## 2. `SEEN9033` (CG Gallery)
- **Steam**: `21,593` bytes (`2,190` insns), `124` CG string references, uses `CGM_BG00..02`, `CGM_BTN00..01`, `CGM_SAM` (thumbnail sprite sheet), and `mode.cgm` opcodes `(1, 4, 2402)` / `(1, 4, 2502)`.
- **2005**: `18,979` bytes (`1,222` insns), `137` CG string references.
- **Feasibility**: **Medium**. Adding the 29 2005 CGs to `SEEN9033` requires either:
  1. Staging a merged `CGM_SAM.g00` thumbnail sheet (combining Steam's Memorial thumbnails + 2005's 18+ thumbnails) and expanding `SEEN9033`'s page/slot tables to reference both Memorial and 2005 CGs, OR
  2. Adding a dedicated extra gallery page in `SEEN9033` pointing to `mode.cgm` indices `69..97`.

## 3. `SEEN5011` (Scene Replay)
- **Steam**: `4,787` bytes (`1,582` insns) — Memorial Edition removed the H-scene replay menu, leaving `SEEN5011` as a minimal stub with `0` `farcall`s.
- **2005**: `164,094` bytes (`7,899` insns) — full Scene Replay implementation with `1,219` `rlBabel` string assignments (`$12[1900]`) and `112` `farcall(9050, 0)` transitions.
- **Feasibility**: **High effort**. Porting 2005's `SEEN5011` to Steam requires stripping all `rlBabel` wrappers (`1,219` strings), re-emitting native Steam UI/text, and mapping replay entries to the new hybrid choice/spliced entrypoints in `SEEN0628..SEEN5007` (plus remapped `koePlay` IDs).

## 4. `SEEN6000` (Title Menu)
- **Steam**: `15,831` bytes (`1,609` insns) — includes Steam's Memorial/Dungeons & Takafumi/Tomoyo After menu options and `farcall(5008)`.
- **2005**: `10,425` bytes (`527` insns).
- **Feasibility**: **Low-Medium** (optional). Only needed if Phase 2 adds a dedicated Scene Replay button to the Steam title screen (otherwise `SEEN9033` is already accessible from Steam's Extras/CG Mode).
