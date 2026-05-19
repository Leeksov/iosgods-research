# iGods patch engine — cave injection & StaticInlineHook

How the iGods cheat redirects the host game's code. Two stages: a
**static** patch baked into the modded IPA, and a **runtime** patch engine
inside the cheat dylib.

---

## 1. Static patch (baked into the IPA's `SimCity` executable)

`SimCity` (patched) and `SimCityOrig` are **byte-identical in size**
(50 660 304 bytes) — the modder added zero new bytes. Everything is
written **in place, into dead padding ("ямы"/caves)**.

Verified by a byte diff: **538 764 changed bytes across 2 358 regions**.

### 1a. Mach-O header
| | ncmds | sizeofcmds |
|---|---|---|
| orig  | 112 | 0x3080 |
| patch | 114 | 0x3110 |

→ **2 extra load commands** (+0x90 bytes), incl. `LC_LOAD_DYLIB` for the
cheat dylib. The 144 bytes fit into the padding between the load-command
block and the first section — no file growth.

### 1b. Trampoline in an `__objc_stubs` `BRK` cave
At file offset `0x1D3E754` (VA `0x101D3E754`):

| | bytes | meaning |
|---|---|---|
| **orig**  | `20 00 20 d4` ×3 | `BRK #1` (0xD4200020) — trap padding between real objc-stubs |
| **patch** | `d1 73 00 90 / 31 be 43 f9 / 20 02 1f d6` | `ADRP X17,#page` / `LDR X17,[X17,#0x778]` / `BR X17` |

The modder overwrote 3 dead `BRK #1` slack instructions with a 3-instr
**redirect trampoline**. `sub_101D3E754`:
```
ADRP X17, 0x102BB6000
LDR  X17, [X17, #0x778]      ; X17 = *(0x102BB6778)
BR   X17                     ; jump to whatever the dylib installed
```

### 1c. The redirect slot
`0x102BB6778` — in the game's `__objc_data`, **statically 0x0**. Filled at
runtime by the cheat dylib with a handler pointer. The trampoline is inert
(`BR` to 0) until the dylib runs.

---

## 2. Runtime patch engine (inside `SimCityBuildIt.dylib`)

The dylib's `__attribute__((constructor))` / InitFuncs decrypt the cat-1/
cat-2 patch records and apply them with cross-task Mach VM calls.

### Applier functions
| Symbol | Role |
|---|---|
| `+[APColorModifier BsfowpyFwNjJVAWestDJX]` | main StaticInlineHook applier — applies up to 3 patch slots per call |
| `-[IGAPMemoryPatcher (jjmzKkuUHjonAJYxw) LlVgJMGOWDbpraZRmJZRgWDJqfnsIZC]` | IGAP-branch applier |
| `sub_BA74` | generic region-patch helper (same VM sequence) |
| `sub_1097C` | applier that reads `_address.secret` (an `IGSecretInt`), checks flag `& 0x200`, decrypts, then patches |
| `sub_91D258` | thin `mach_vm_write` primitive |

### The write sequence (identical in all appliers)
```c
mach_vm_region(task, &addr, &size, VM_REGION_BASIC_INFO_64 /*9*/,
               info, &cnt, &object_name);          // read current prot
if ((cur_prot & VM_PROT_WRITE) == 0)
    vm_protect(task, region, size, /*set_max*/0, 0x13);  // R|W|COPY
vm_write(task, dest, (vm_offset_t)src, size);       // write patch bytes
vm_protect(task, region, size, 0, cur_prot);        // restore protection
```
- `0x13` = `VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY`. The `VM_PROT_COPY`
  bit forces copy-on-write so even shared / read-only code pages become
  writable.
- `sub_91D258`: `mach_vm_write(mach_task_self_, address, data, size)`.

`+[APColorModifier BsfowpyFwNjJVAWestDJX]` is **page-batched**: it groups
the patch records by page, reads each target page whole into a
`getpagesize()` scratch buffer, splices in every patch that lands on that
page, then writes the page back. A record that crosses a page boundary is
split across two consecutive page writes. The three `vm_write` blocks
visible in the decompilation are the **three flush sites** (new-page
flush, page-straddle flush, final flush) — not three semantic writes.

Each flush goes through a 3-way switch:
1. **capture** — if a collector array is registered in
   `[[NSThread currentThread] threadDictionary]`, the `{addr,data}` pair
   is recorded into it and memory is left untouched (dry-run / observer).
2. **MSHookMemory** — `+[APColorModifier supportMsHookMemory]` returns
   `0` in this build, so this branch is dead.
3. **direct** — the `mach_vm_region → vm_protect → vm_write → restore`
   sequence above.

`sub_BA74` / `sub_1097C` are the single-record install / restore
appliers: `sub_BA74` decrypts `patchData`+`address` and writes the hook
bytes; `sub_1097C` decrypts `address`+`originalData` and writes the saved
original bytes back (un-hook).

### Patch records
Targets are stored as encrypted EncStr records (see `igods_RE.md` §2):
PAT = offset (`IGSecretInt`), PAIRED = bytes (`IGSecretData`),
ADDR = handler address. cat-1/cat-2 → need the server-delivered keys.

---

## 3. End-to-end flow

```
[modded IPA build time]
  • +2 load commands  -> LC padding cave
  • 3-instr trampoline -> __objc_stubs BRK cave (0x101D3E754)
  • slot 0x102BB6778  -> left 0
[runtime, cheat dylib loads]
  • decrypt cat-1/2 patch records (IGSecret)
  • APColorModifier / IGAPMemoryPatcher:
      mach_vm_region -> vm_protect(R|W|COPY) -> vm_write -> restore
  • write handler pointer into 0x102BB6778 (and sibling slots)
[game runs]
  • patched call-site -> trampoline 0x101D3E754
  • BR *(0x102BB6778) -> cheat dylib handler
```

"Custom relocation" = exactly this: code/pointers injected into Mach-O
**padding caves** (BRK slack, LC slack) with **zero file growth**, then
finished at runtime by the dylib's Mach-VM patch engine.

---

## 4. Reconstruction

[`recon/igods_static_inline_hook.c`](../recon/igods_static_inline_hook.c)
is a clean-room C reconstruction of the runtime engine, rebuilt from the
Hex-Rays pseudocode. It covers:

| Section | Reconstructs |
|---|---|
| `igsecret_decode` | `sub_14DA4` + `IGSecret_decrypt` — EncStr decrypt, hex-text unpack, endian-group swap |
| `igods_vm_write_region` | the `mach_vm_region → vm_protect(R\|W\|COPY) → vm_write → restore` primitive |
| `igods_mach_vm_write` | `sub_91D258` — the Swift-side `mach_vm_write` wrapper |
| `igods_apply_region` | the capture / MSHookMemory / direct 3-way flush switch |
| `igods_apply_patches` | `+[APColorModifier BsfowpyFwNjJVAWestDJX]` — page-batched applier |
| `igods_hook_install` / `igods_hook_restore` | `sub_BA74` / `sub_1097C` — single-record install / restore |
| `emit_redirect` / `igods_arm_redirect` | arm64 `ADRP/LDR/BR` redirect codegen + slot arming |

`emit_redirect` reproduces the exact baked trampoline: encoding it for
`cave = 0x101D3E754`, `slot = 0x102BB6778` yields the instruction words
`0x900073D1 / 0xF943BE31 / 0xD61F0220` — i.e. the little-endian bytes
`d1 73 00 90 / 31 be 43 f9 / 20 02 1f d6`, byte-identical to §1b.

---

## Address reference

| Addr | What |
|---|---|
| game `0x101D3E754` | injected redirect trampoline (was `BRK #1` ×3) |
| game `0x102BB6778` | redirect slot in `__objc_data` (runtime-filled) |
| dylib `APColorModifier BsfowpyFwNjJVAWestDJX` | StaticInlineHook applier |
| dylib `sub_91D258` | `mach_vm_write` primitive |
| dylib `sub_BA74`, `sub_1097C` | VM patch helpers |
| dylib `jjmzKkuUHjonAJYxw` | `IGAPMemoryPatcher` class |
