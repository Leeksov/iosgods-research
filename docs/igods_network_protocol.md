# iGods cheat — network protocol (SimCityBuildIt.dylib)

Reconstructed from the deobfuscated `SimCityBuildIt_clean.dylib` (iosgods_deob
bake: cat-0 strings decrypted) + IDA analysis. Two independent channels.

---

## Channel A — public content (Obj-C, `APUrlRequest`)

NSURLSession, ephemeral config, 5-cert Let's-Encrypt pinning.

| Request | Method | URL | Notes |
|---|---|---|---|
| announcements | GET | `https://www.iosgods.com/menu/announcements.json` | header `User-Agent: IGMenu 1.0` |
| socials       | GET | `https://www.iosgods.com/menu/menuSocial.json`   | twitter/facebook usernames |

No auth, no params. Response = plain JSON. Not involved in cheat unlock.

---

## Channel B — auth + key delivery (Swift `SecureInvoke` / `SecureNetworkClient.swift`)

Hand-rolled HTTPS, **NOT** NSURLSession. Module `DdmvcoGizdkbetem`
(obfuscated), class `DdmvcoMnocyjvAbikvn`.

### Transport
- raw BSD socket: `socket()` + `connect()`  (`SecureInvoke_connectTLS_request` @0xAEE474)
- TLS: Apple SecureTransport — `SSLCreateContext`, `SSLSetConnection`,
  `SSLSetPeerDomainName`, `SSLHandshake` (retry loop on `errSSLWouldBlock`),
  `SSLRead`/`SSLWrite`   (`SecureInvoke_setupTLS` @0xAF2044)
- send: `SecureInvoke_sendData` @0xAF07C4 → `SSLWrite`
- recv: `SecureInvoke_receiveData` @0xAF6698 — 8 KB chunks into `Foundation.Data`,
  10 MB hard cap
- **every libc/Security symbol is resolved via `dlsym` at runtime** — they do
  not appear in the import table (anti-analysis / anti-hook). Failure logs:
  `[SecureInvoke] Failed to resolve {socket,connect,recv,SSLSetConnection,
  SSLHandshake,gai_strerror,strerror}`
- TLS error refs: `-50 errSecParam`, `-9806 errSSLClosedAbort`,
  `-9807 errSSLPeerHandshakeFail`

### HTTP (manual HTTP/1.1)
Request = method + URL + header array (Swift structs `BLELEsrqbax.*`) + body.
Response parsed by hand:
- status line → `statusCode`
- headers: `Content-Length` (`Found Content-Length:`) OR
  `Transfer-Encoding: chunked` (`Found chunked encoding`,
  `Chunked response, has final chunk:`); else error
  `No Content-Length and not chunked:`
- header names used: `Content-Type`, `User-Agent`, `host`
- content types: `application/json`, `application/x-www-form-urlencoded`

### Request 1 — Firebase anonymous sign-up
```
POST https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=AIzaSyB5yx2BPdS85u_85BMhUmBg57MQp0rvGAc
Content-Type: application/json

{"returnSecureToken":true}
```
Response (JSON): `idToken`, `refreshToken`, `localId`, `expiresIn`, `kind`
(on failure: `error` / `message`).

### Request 2 — Firebase token refresh
```
POST https://securetoken.googleapis.com/v1/token?key=AIzaSyB5yx2BPdS85u_85BMhUmBg57MQp0rvGAc
Content-Type: application/x-www-form-urlencoded

grant_type=refresh_token&refresh_token=<refreshToken>
```
Response (JSON): `id_token`, `refresh_token`, `expires_in`.

### Request 3 — RTDB ownership check
```
GET https://gamecore-dcf13-default-rtdb.asia-southeast1.firebasedatabase.app/Projects/<project>/<node>/ownerUid.json?auth=<idToken>
```
Template: `https://%@/Projects/%@/%@/ownerUid.json?auth=%@`
Response: the owning Firebase UID (string) — compared against this device's
`localId` to gate access.

### Request 4 — RTDB key fetch  (delivers cat-1 / cat-2)
```
GET https://gamecore-dcf13-default-rtdb.asia-southeast1.firebasedatabase.app/Projects/<project>/<node>.json?auth=<idToken>
```
Template: `https://%@/Projects/%@/%@.json?auth=%@`
Response JSON carries the AES key blobs. The Swift handler
`iGods_installCatKeys_fromRTDB` (@0xB2BAD4) iterates a `{key_id: Data}`
map and installs each via `IGSecret_installKeyFromData` (@0x996F6C):
`g_secretKeyTable[key_id] = blob`, bit set in `qword_D0D028`, published
through `Combine.CurrentValueSubject`.

After install, `IGSecret_keyForSlot` returns the cat-1/cat-2 key and
`IGSecret_decrypt` (@0x995D34, AES-128-CBC) unlocks the premium patches.

---

## Backend summary
- Firebase project `gamecore-dcf13` (region asia-southeast1)
- Firebase Web API key `AIzaSyB5yx2BPdS85u_85BMhUmBg57MQp0rvGAc`
- Auth = Firebase **anonymous** account; license = an RTDB `Projects/*` node
  whose `ownerUid` must match the device's anonymous UID
- also referenced: `app.iosgods.com`, `iosgods.com/subscriptions/`

## Error types (Swift enums)
- `SecureNetworkError` (`SecureNetworking/SecureNetworkError.swift`)
- `ViPError.{notEncrypted, missingKey(keyId:), wrongKey(keyId:),
  wrongValue(value:), decryptionFailed(code:)}`

## MITM note
The fishhook bypass (PatchDumper +22) hooks `SecTrustEvaluate` — that only
covers Channel A (NSURLSession). Channel B uses SecureTransport
(`SSLHandshake`) directly and never calls `SecTrustEvaluate`; to intercept it
hook `SSLHandshake`/`SSLRead`/`SSLWrite` or intercept `dlsym` itself.
