# igods-re

Reverse-engineering notes for the **iGods "iGMenu" cheat framework**
(analysed on `SimCityBuildIt.dylib`, cross-referenced against the
unobfuscated `Homescapes.dylib` build).

Pure analysis / documentation — no cheat binaries or game assets are
included in this repo.

## Contents

### docs/
- [`igods_RE.md`](docs/igods_RE.md) — main report: obfuscation layers,
  IGSecret encryption, device_id/HWID, my_key, BlockPals auth validator,
  anti-tamper, Access-Denied dialog, SecureInvoke network stack, patch
  system, key-address reference.
- [`igods_network_protocol.md`](docs/igods_network_protocol.md) — the two
  network channels, endpoints, request/response structures, headers.
- [`igods_patch_engine.md`](docs/igods_patch_engine.md) — cave-injection
  patch engine: static in-place IPA patch (BRK-cave trampoline, +2 load
  commands, runtime-filled redirect slot) and the dylib's Mach-VM patch
  appliers (`mach_vm_region → vm_protect(R|W|COPY) → vm_write → restore`).
- [`igods_igsecret.md`](docs/igods_igsecret.md) — the IGSecret
  encrypted-record subsystem: `EncStr` layout, the AES-128-CBC core
  (`IGSecret_decrypt` / `keyForSlot` / `deriveKey`), the 43 decrypt
  thunks, and the patch / anti-tamper / config usage map.

### recon/
Clean-room reconstructions rebuilt from the decompiled pseudocode.
- [`igods_static_inline_hook.c`](recon/igods_static_inline_hook.c) — the
  runtime patch engine (EncStr decrypt, the Mach-VM write primitive, the
  page-batched applier, install/restore, arm64 redirect codegen).
- [`igods_igsecret.c`](recon/igods_igsecret.c) — the IGSecret crypto core
  (`IGSecret_decrypt` / `keyForSlot` / `deriveKey`).

### maps/
Obfuscated → real-name mappings (recovered by structural fingerprint
matching `SimCityBuildIt.dylib` against the unobfuscated Homescapes build).
- [`igods_class_map.txt`](maps/igods_class_map.txt) — 66 classes
- [`igods_full_map.txt`](maps/igods_full_map.txt) — per-class methods + ivars
- [`igods_selector_dict.txt`](maps/igods_selector_dict.txt) — 308 obf→real selectors
- [`igods_ivar_dict.txt`](maps/igods_ivar_dict.txt) — 182 obf→real ivars
- [`igods_map.json`](maps/igods_map.json) — combined, machine-readable

## Method

- IDA Pro + Hex-Rays, scripted via the ida-mcp bridge.
- Name recovery: IDF-weighted Jaccard over each class's imported C
  functions + Apple selectors sent (both PPiOS-rename-stable), 1:1
  greedy assignment.
- String recovery: iGods cat-0 AES-128-CBC decryption (baked key).

## Related tooling (separate projects, not in this repo)

- `iosgods_deob_tool` — static deobfuscator for iGods dylibs.
- `PatchDumper` — Substrate tweak used for runtime observation.

## Status

First consolidated pass. Possible deeper sections: full control-flow of
`sub_B93934` / `sub_B8B048`, `sub_BA4C30` HMAC, the `IGSecret_deriveKey`
key-schedule, per-subsystem cat-0 string dump.
