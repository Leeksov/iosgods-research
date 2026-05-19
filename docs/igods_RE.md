# iGods cheat framework — reverse-engineering report

Target: **SimCityBuildIt.dylib** (iGods "iGMenu" cheat for SimCity BuildIt,
by "Laxus"). 14 542 563 bytes, arm64 Mach-O. Companion analysis on the
unobfuscated **Homescapes.dylib** build.

All addresses are file offsets / unslid VAs (the dylib has `__TEXT`
vmaddr = 0, so offset == VA).

---

## 1. Obfuscation layers

| Layer | What it does | Recovery |
|---|---|---|
| PPiOS name obfuscation | classes, selectors, ivars, Swift module/type names → random strings | structural fingerprint match vs Homescapes → `igods_class_map.txt` |
| iGods string encryption | per-string AES-128-CBC ("cat-0/1/2") | `IGSecret_decrypt`; `iosgods_deob bake` |
| Hikari | minimal — 0 control-flow flattening, 0 bogus-CF; only light Substitution residue | `algebraic.py` / `iosgods_clean.py` (rarely needed) |
| dlsym indirection | syscalls/crypto resolved at runtime, absent from import table | hook real funcs inline |

---

## 2. IGSecret — string/data encryption

Every sensitive constant (URLs, keys, JB paths, dictionary keys) is stored
as an **EncStr** record and decrypted on demand.

### EncStr struct (in `__const`)
```
+0   u32  length        plaintext length
+4   u32  flags         bit0=encrypted  bit3=disabled  bit4=double-encrypt
                        HIBYTE(flags) = key_id  (0=cat-0, 1=cat-1, 2=cat-2)
+8   u8[16] iv          AES-CBC IV
+24  u8[]  ciphertext   length rounded up to 16-byte block
```
Record-type flags (`__const` scan): `0x101` NAME, `0x105` KEYBLOB,
`0x201` ADDR cat-0, `0x01031211`/`0x01021411` PAT/PAIRED cat-1,
`0x02031211`/`0x02021411` cat-2, `0x02000211` ADDR cat-2.

### Functions
| Addr | Name | Role |
|---|---|---|
| `0x995D34` | `IGSecret_decrypt` | AES-128-CBC + PKCS7; double-decrypt if flag bit4 |
| `0x99700C` | `IGSecret_keyForSlot` | `g_secretKeyTable[key_id]`; cat-0 defaults to `g_cat0KeyBlob` |
| `0x997048` | `IGSecret_deriveKey` | 16-byte AES key from a key-blob (XOR-deobf 32 bytes, fold halves) |
| `0x9951D0` | `aes128_init_key_iv` | AES key schedule + IV |
| `0x9958F4` | `aes128_cbc_decrypt` | CBC decrypt |
| `0x996E9C` | `IGSecret_installKey` | `g_secretKeyTable[id]=blob`, bit in `qword_D0D028` |
| `0x996F6C` | `IGSecret_installKeyFromData` | install cat-N key from raw `Data` |

### Globals
- `g_secretKeyTable` @ `0xD42450` — slot[0..2] key pointers
- `g_cat0KeyBlob` @ `0xBC52FC` — baked cat-0 key blob
- `qword_D0D028` — "key installed" bitmask

### Keys
- **cat-0 key** = `b757f82121d87361ac80ae8974e95a2b` (derived from `g_cat0KeyBlob`)
- **master_key** (HMAC secret) =
  `7f416e968d330eb8cdee42a63be30fa3761f802c7ea465786a5132a5beaf13c7`
- cat-1 / cat-2 keys: runtime-only, delivered by the server into
  `g_secretKeyTable[1..2]` → cat-1/cat-2 records statically undecryptable.

cat-0 is fully decryptable offline (key is baked).

---

## 3. device_id (HWID) — `sub_B89574`

```
device_id = UPPER( first-20-hex(
              SHA256( SHA256(model + IDFV + bundleId + salt1) + salt2 ) ))
```
Inputs and their iOS source:
| Input | System API |
|---|---|
| model | `uname().machine` |
| IDFV  | `-[[UIDevice currentDevice] identifierForVendor].UUIDString` |
| bundleId | `-[[NSBundle mainBundle] bundleIdentifier]` |
| salt1, salt2 | baked cat-0 EncStr strings (constant) |

Only **IDFV** is per-device-unique; everything else is constant across
installs of the same app build. Result cached at `qword_D41C10`
(20 uppercase-hex chars). `sub_B89574` also derives a 32-byte HMAC key
(2nd out-param) from device_id + master_key.

---

## 4. my_key — `sub_B91934`

The "Copy & Exit" clipboard value. 24 bytes / 48 hex:
```
[0..9]   device_id           (10 bytes)
[10..13] bswap32(unixTime)   (4 bytes, big-endian)
[14..23] HMAC tail           (10 bytes) = HMAC-SHA256(master_key, data[0..13])[0..9]
```
The server/admin returns a **verified_key** = same layout, last 10 bytes
re-signed by the server, issued for a specific device_id + timestamp.

---

## 5. BlockPals auth validator — `sub_B93934`

Validates the server response dict and unlocks the cheat.
- Entry: anti-debug — `sysctl(KERN_PROC)` → `p_flag & P_TRACED`; under a
  debugger it deliberately fails and XOR-corrupts `xmmword_D411C0`.
- Parses the response dict, HMAC-verifies (`CCHmac`, `sub_BA4C30` =
  HMAC-SHA256 with master_key, `sub_B9F250` constant-time compare).
- **Success** → `byte_D41108 = 1`, `xmmword_D411C0 = <16-byte server
  secret>`, installs cat-1/cat-2 keys.
- **Failure** → `sub_B90764(errcode)` and/or async-dispatch `sub_BA5418`.
  Error codes: 1003, 1005, 1006, 1007, 1008.

`sub_BA5418` is invoked **async** (`dispatch_async` to main queue) as a
pure side-effect — the validator does not abort on it.

---

## 6. Anti-tamper — `sub_B8B048`

Size `0x53F4`. Anti-jailbreak / anti-hook / anti-debug + Firebase refresh.
NOT a relocator (no `memcpy`/`mach_vm_*`/`vm_protect`).

1. **Anti-debug** — `sysctl(KERN_PROC)` (P_TRACED), `task_get_exception_ports`.
2. **Env vars** — `getenv`: `DYLD_INSERT_LIBRARIES`,
   `DYLD_FORCE_FLAT_NAMESPACE`, `_MSSafeMode`.
3. **JB filesystem** — `stat()` on 15 paths: `/Applications/Cydia.app`,
   `Sileo.app`, `Zebra.app`, `/Library/MobileSubstrate/*`, `/bin/bash`,
   `/usr/sbin/sshd`, `/usr/bin/ssh`, `/etc/apt`, `/var/lib/apt`, …
4. **Injected-dylib scan** — `_dyld_image_count` + `_dyld_get_image_name`
   + `strcasestr` vs blocklist: `FridaGadget, frida, cynject, cycript,
   libsubstrate, libsubstitute, libhooker, TweakInject, ElleKit,
   RocketBootstrap, MobileSubstrate, ChoicyLoader, SubstrateLoader,
   libreveal, PreferenceLoader`.
5. On any detection → async-dispatch `sub_BA5418` (Access-Denied).
6. **Firebase token refresh**: `POST securetoken.googleapis.com/v1/token
   ?key=AIzaSyB5yx2BPdS85u_85BMhUmBg57MQp0rvGAc`, body
   `grant_type=refresh_token&refresh_token=%@`.

---

## 7. Access-Denied dialog + kill switch

| Addr | Name | Role |
|---|---|---|
| `0x BA5418` | dialog builder | red `APAlertController`-style UI; `[UIPasteboard setString:]` auto-copy of error code; `pthread_create(sub_BA62F8)` |
| `0x BA62F8` | kill-switch thread | crashes the process ~400 ms after a failed auth |

`sub_BA5418` returns `void` — replacing it with a no-op kills all three
side-effects (UI, clipboard, kill-switch) at once.

---

## 8. SecureInvoke — custom HTTPS stack

Swift module `DdmvcoGizdkbetem` (obfuscated), `SecureNetworking/
SecureNetworkClient.swift`. Hand-rolled HTTPS, bypasses NSURLSession.

| Addr | Role |
|---|---|
| `0xAEE474` | orchestrator: `socket()`→`connect()`→TLS→send→recv |
| `0xAF2044` | `setupTLS(socketFD:hostname:)` — SecureTransport handshake |
| `0xAF07C4` | `sendData` — `SSLWrite` |
| `0xAF6698` | `receiveData` — `SSLRead`, manual HTTP/1.1 parse |

All of `socket/connect/recv/SSLSetConnection/SSLHandshake` are resolved
via `dlsym` at runtime (not in the import table). Manual HTTP/1.1:
`Content-Length` and `Transfer-Encoding: chunked` parsed by hand.

---

## 9. Network channels

### Channel A — `APUrlRequest` (Obj-C, NSURLSession)
Ephemeral session, `User-Agent: IGMenu 1.0`, **5-cert Let's-Encrypt
pinning** in `URLSession:didReceiveChallenge:`. Endpoints:
- `https://www.iosgods.com/menu/announcements.json`
- `https://www.iosgods.com/menu/menuSocial.json`
- `https://www.iosgods.com/menu/authannouncements.json`

### Channel B — SecureInvoke (Swift)
- Firebase anon sign-up: `identitytoolkit.googleapis.com/v1/accounts:signUp`
- Firebase token refresh: `securetoken.googleapis.com/v1/token`
- Firebase RTDB: `gamecore-dcf13-default-rtdb.asia-southeast1.firebasedatabase.app`
  — `/Projects/<proj>/<node>/ownerUid.json?auth=<idToken>` and
  `…/<node>.json?auth=<idToken>` (cat-key delivery)
- `track.mahaloads.com` — `/api/v1/{batch,event,collect}`, app-layer
  encrypted bodies (iGods telemetry / loader)

Firebase project `gamecore-dcf13`, API key
`AIzaSyB5yx2BPdS85u_85BMhUmBg57MQp0rvGAc`.

---

## 10. Patch system

iGods byte-patches are cat-1/cat-2 EncStr records (PAT = offset,
PAIRED = replacement bytes), paired by VA order, named via nearby NAME
records. Decryptable only with the runtime-delivered cat-1/cat-2 keys.
Patch engine class = `APPatch` (`fKsCxYo`), menu = `APMenu` (`stPtPi`),
applied via `APColorModifier` (`mach_vm_write`/`vm_protect`).

---

## 11. Key address reference

| Addr | Symbol |
|---|---|
| `0x995D34` | IGSecret_decrypt |
| `0x99700C` | IGSecret_keyForSlot |
| `0x997048` | IGSecret_deriveKey |
| `0x996F6C` | IGSecret_installKeyFromData |
| `0xB89574` | device_id generator |
| `0xB91934` | my_key generator |
| `0xB93934` | BlockPals validator |
| `0xB8B048` | anti-tamper |
| `0xBA5418` | Access-Denied dialog builder |
| `0xBA62F8` | kill-switch thread |
| `0xAEE474` | SecureInvoke orchestrator |
| `0xD42450` | g_secretKeyTable |
| `0xD41108` | byte_D41108 (BlockPals-validated flag) |
| `0xD411C0` | xmmword_D411C0 (unlock secret) |
| `0xD41C10` | qword_D41C10 (cached device_id) |
| `0xBC52FC` | g_cat0KeyBlob |

Class/method/ivar maps: `igods_class_map.txt`, `igods_full_map.txt`,
`igods_selector_dict.txt`, `igods_ivar_dict.txt`, `igods_map.json`.
Network protocol detail: `igods_network_protocol.md`.
