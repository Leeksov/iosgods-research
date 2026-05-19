# iGods IGSecret — encrypted-record subsystem

Every sensitive constant in the iGods cheat (patch addresses, patch
bytes, endpoints, keys, config) is stored as an **IGSecret EncStr**
record and decrypted on demand. This is the single crypto core the whole
framework funnels through.

Analysed on `SimCityBuildIt.dylib`. Complements `igods_RE.md` §2.

---

## 1. The `EncStr` record

A flat blob, no objc header:

| off | type | field |
|---|---|---|
| +0  | `u32`     | `length` — plaintext byte count |
| +4  | `u32`     | `flags` — see below |
| +8  | `u8[16]`  | `iv` — AES-128-CBC IV |
| +24 | `u8[...]` | `cipher` — ciphertext (16-byte padded) |

### flags word
| bit / mask | meaning |
|---|---|
| `0x0001` | **encrypted** — if clear, `cipher` is plaintext (straight copy) |
| `0x0008` | **disabled** — decrypt refuses, returns `6` |
| `0x0010` | **double** — routes through the two-stage buffer path (§3) |
| `0x0200` | record carries a **target address** (address-slot) |
| `0x0400` | record carries **bytes** (data-slot) |
| `0x1000` | plaintext is an **ASCII hex string** — unpack to nibbles |
| `0x30000` | `(flags>>16)&3` = endian-swap **group exponent** (`1<<n`) |
| `0xFF000000` | `HIBYTE` = **key_id** — which key slot to use |

`length`, `flags` and `iv` are the obfuscation surface — the decryptor
folds them into junk arithmetic so any edit trips a tamper path.

---

## 2. Crypto core

```
IGSecret_decrypt(EncStr*, out)      0x995D34   AES-128-CBC record decrypt
  └ IGSecret_keyForSlot(slot, &key) 0x99700C   slot -> key blob
      └ IGSecret_deriveKey(&key, blob) 0x997048  blob -> 16-byte AES key
  └ aes128_init_key_iv              0x9951D0   key expansion + IV
  └ aes128_cbc_decrypt              0x9958F4   standard CBC
```

### 2a. `IGSecret_decrypt`
```c
flags = enc->flags;
if (flags & 0x8)  return 6;            // disabled
key_id = flags >> 24;
if (flags & 0x10) -> two-stage path (§3)
else:
  if (IGSecret_keyForSlot(key_id, &key) != 0) return <err>;
  if (!(flags & 1)) { memcpy(out, enc->cipher, enc->length); return 0; }
  padlen = enc->length + (16 - (enc->length & 0xF));   // round up to block
  buf = malloc(padlen); memcpy(buf, enc->cipher, padlen);
  aes128_cbc_decrypt(key, enc->iv, buf, padlen);
  // PKCS7-ish: last byte must be <= 0x10
  memcpy(out, buf, enc->length);       // with a running checksum
  wipe+free(buf);
  return 0;
```
**Return codes:** `0` ok · `1` failure (alloc / empty output) · `3` no
key for slot · `5` padding error · `6` disabled or key-integrity fail.

The decompilation is laced with dead arithmetic — a `0xCAFE` LFSR
(`v>>5 ^ 8*v`), an IV XOR-fold (`v68`), per-byte XOR keystreams whose
results are stored to throwaway vars. None of it changes the output;
it exists so a patched `length`/`flags`/`iv` corrupts a tamper var.

### 2b. `IGSecret_keyForSlot`
```c
blob = g_secretKeyTable[slot];         // 0xD42450, pointer table
if (slot == 0 && !blob)                // slot 0 lazily bound to cat-0
    blob = g_secretKeyTable[0] = &g_cat0KeyBlob;
if (!blob) return 3;                   // cat-1 / cat-2 slot not yet filled
return IGSecret_deriveKey(&key, blob);
```
Slot 0 is **cat-0** (baked-in). Slots ≥1 are **cat-1 / cat-2** — their
blobs are written into `g_secretKeyTable` at runtime only after the
licensing server delivers the keys (see `igods_network_protocol.md`).

### 2c. `IGSecret_deriveKey` — blob → 16-byte key
The key is never stored in clear either. `g_cat0KeyBlob` (`0xBC52FC`,
64 bytes):
```
14 00 00 00  05 01 00 00                              header (len/flags)
0f 5b d7 a3 51 9e 3f 58  d3 84 20 8d 40 25 a9 2c      [+8 ..+24)
87 8c 4d ae da 46 c5 38 1b 58 06 e4 27 d6 82 75       [+24..+40)  obfuscated
30 db b5 8f fb 9e b6 59 b7 d8 a8 6d 53 3f d8 5e       [+40..+56)  key material
00 00 00 00 01 00 00 00                               [+56..+64)
```
```c
// integrity: XOR the 4 dwords at blob[0..16); all-ones => return 6
material[32] = blob[24..56) de-obfuscated with a rolling-XOR keystream
key[16]      = material[0..16)  XOR  material[16..32)   // fold halves
// checksum key; if 0 => return 1
```
For cat-0 this yields the AES key `b757f82121d87361ac80ae8974e95a2b`.

---

## 3. The `0x10` "double" path

When `flags & 0x10` is set, `IGSecret_decrypt` runs a two-buffer
sequence: stage 1 decrypts (or copies) the original record into a temp
buffer; stage 2 re-wraps that plaintext as a fresh `EncStr` **with flags
masked `& 0xFFFFFFE0`** (bits 0–4 cleared) and a `keyForSlot(0)` call.

Because bit 0 is cleared, stage 2 always takes the *not-encrypted*
`memcpy` branch — the stage-2 AES block is unreachable. Net effect:
`double` = one decrypt + an extra buffered copy. It is an
anti-analysis decoy, not a real second cipher layer.

---

## 4. The decode wrapper

`IGSecret_decrypt` only returns raw plaintext. Callers that need a
usable address or byte buffer wrap it in a **decode** step —
canonical form is `sub_997768` (`0x997768`); the patch appliers
(`sub_BA74`, `sub_1097C`, `+[APColorModifier …]`) inline the same code:

```c
buf = malloc(enc->length);
IGSecret_decrypt(enc, buf);             // via a dispatch_sync thunk
if (flags & 0x1000)                     // hex-text
    buf = hex_unpack(buf);              // strip "0x", pack nibbles big-endian
else {                                  // raw
    g = 1 << ((flags >> 16) & 3);       // exp2(HIWORD & 3)
    byte-reverse buf in groups of g;    // BE<->LE
}
```
For an **address-slot** record the decoded buffer's first qword is the
target VA; for a **data-slot** record the buffer *is* the bytes. This is
reconstructed in [`recon/igods_static_inline_hook.c`](../recon/igods_static_inline_hook.c)
as `igsecret_decode`.

---

## 5. The decrypt thunks

`IGSecret_decrypt` is never called directly — always through a tiny
**Swift closure** dispatched on a global queue (`dispatch_sync`). There
are **43 such thunks**, all structural clones; they differ only in block
field offsets. Body:

```c
v = field_A ^ field_B;                  // tamper sentinels
if (v == -1 && !secret)        status = 1;          // tampered
else if (IGSecret_decrypt && v != 0x12345678)
       status = IGSecret_decrypt(secret, out);      // real path
else                            status = 6;
rotate(tamper_field_1); rotate(tamper_field_2);
```
`0x12345678`, `-1`, and "is `IGSecret_decrypt` non-null" are all
always-true/always-false in an untampered image — pure tamper bait.

Three clone families, by call site:

| family | size | count | used by |
|---|---|---|---|
| `sub_14DA4`, `sub_15EEC`, `sub_19FFC`, `sub_22CD4`, `sub_3B6F0` | `0x1E4` | 5 | **patch system** |
| `sub_999F1C` … (36 total) | `0x168` | 36 | **IGSecret core / config** |
| `sub_BA15B8` | `0x14C` | 1 | **anti-tamper** |

Plus one decrypt **inlined** into the obfuscated monolith `sub_8A4FF8`
(0x3A588 bytes) — 43 reference sites total.

---

## 6. Where IGSecret is used — subsystem map

| subsystem | thunk | consumers |
|---|---|---|
| **Patch / StaticInlineHook** | `0x1E4` family | `+[APColorModifier applyPatch \| queueableApplyPatch \| saveOriginalData \| queueableRevertPatch \| rYemKK… \| SsjKU… \| xnCltG…]`, `sub_BA74`, `sub_1097C`, `sub_13A08` |
| **IGSecret core / config** | `0x168` family | `sub_997768` (public decoder), `sub_997EA4`, `sub_998568`, `sub_998C48` |
| **Anti-tamper / integrity** | `sub_BA15B8` | `sub_B8B048` (30+ decrypts), `sub_B89574` |
| **Obfuscated monolith** | inlined | `sub_8A4FF8` |

So all three of the cheat's secret-bearing subsystems — the patch
engine, the config/keys layer, and the integrity checker — share this
one `IGSecret_decrypt` core. Recover the cat-1/cat-2 keys (server-side)
and every encrypted record in the binary becomes readable.

---

## Address reference

| Addr | What |
|---|---|
| `0x995D34` | `IGSecret_decrypt` — core AES-128-CBC record decrypt |
| `0x99700C` | `IGSecret_keyForSlot` — slot → key blob |
| `0x997048` | `IGSecret_deriveKey` — key blob → 16-byte AES key |
| `0x9951D0` | `aes128_init_key_iv` |
| `0x9958F4` | `aes128_cbc_decrypt` |
| `0xD42450` | `g_secretKeyTable` — per-slot key-blob pointer table |
| `0xBC52FC` | `g_cat0KeyBlob` — baked cat-0 key blob (64 bytes) |
| `0x997768` | `sub_997768` — canonical IGSecret decode wrapper |
| `0x8A4FF8` | `sub_8A4FF8` — obfuscated monolith (inlined decrypt) |
| `0xB8B048` | `sub_B8B048` — anti-tamper checker (heavy IGSecret use) |
