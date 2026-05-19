/*
 * igods_igsecret.c
 *
 * Clean-room C reconstruction of the iGods IGSecret crypto core,
 * rebuilt from Hex-Rays pseudocode of SimCityBuildIt.dylib:
 *
 *   IGSecret_decrypt      0x995D34   AES-128-CBC record decrypt
 *   IGSecret_keyForSlot   0x99700C   key slot -> key blob
 *   IGSecret_deriveKey    0x997048   key blob -> 16-byte AES key
 *
 * The original is laced with dead anti-tamper arithmetic (LFSRs, XOR
 * folds, throwaway keystreams) that does not affect output. That noise
 * is omitted here; see docs/igods_igsecret.md for what it guards.
 *
 * RE documentation output. AES-128 itself is standard; use any library.
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* ===================================================================== */
/* EncStr record                                                         */
/* ===================================================================== */
typedef struct __attribute__((packed)) {
    uint32_t length;     /* +0   plaintext byte count             */
    uint32_t flags;      /* +4   see ENC_* below                  */
    uint8_t  iv[16];     /* +8   AES-128-CBC IV                   */
    uint8_t  cipher[];   /* +24  ciphertext (16-byte padded)      */
} EncStr;

#define ENC_ENCRYPTED  0x0001u   /* clear => cipher is plaintext       */
#define ENC_DISABLED   0x0008u   /* decrypt refuses, returns 6         */
#define ENC_DOUBLE     0x0010u   /* two-stage buffer path              */
#define ENC_ADDR_SLOT  0x0200u   /* record carries a target address   */
#define ENC_DATA_SLOT  0x0400u   /* record carries bytes               */
#define ENC_HEX_TEXT   0x1000u   /* plaintext is an ASCII hex string   */
#define ENC_KEY_ID(f)  ((f) >> 24)            /* HIBYTE = key slot     */
#define ENC_SWAP(f)    (1u << (((f) >> 16) & 3u))  /* endian group     */

/* IGSecret_decrypt return codes */
enum {
    IGS_OK        = 0,
    IGS_FAIL      = 1,   /* alloc failure / empty output      */
    IGS_NO_KEY    = 3,   /* no key blob bound to that slot    */
    IGS_PAD_ERR   = 5,   /* padding length out of range       */
    IGS_DISABLED  = 6,   /* ENC_DISABLED or key integrity bad */
};

/* standard AES-128-CBC; supply from any crypto library */
extern void aes128_cbc_decrypt(const uint8_t key[16], const uint8_t iv[16],
                               uint8_t *buf, size_t len);

/* ===================================================================== */
/* 1. Key derivation                                                     */
/* ===================================================================== */
/*
 * A key blob is 64 bytes:
 *   [0  ..16)  four u32 integrity words (XOR-folded; all-ones => bad)
 *   [24 ..56)  32 bytes of obfuscated key material
 * The AES key is the de-obfuscated material folded in half:
 *   key[j] = material[j] ^ material[j+16]
 */
static int igsecret_derive_key(uint8_t out_key[16], const uint8_t blob[64])
{
    /* integrity: XOR the four little-endian dwords of blob[0..16) */
    uint32_t chk = 0;
    for (int i = 0; i < 4; i++) {
        uint32_t w;
        memcpy(&w, blob + 4 * i, 4);
        chk ^= w;
    }
    if (chk == 0xFFFFFFFFu)
        return IGS_DISABLED;

    /* de-obfuscate blob[24..56) with a rolling 1-bit-rotate XOR keystream */
    uint8_t material[32];
    uint8_t ks = 0x37;                       /* keystream seed */
    for (int i = 0; i < 32; i++) {
        material[i] = ks ^ blob[24 + i];
        ks = (uint8_t)(ks << 1) | (ks >> 7); /* rotate-left-1 */
    }

    /* fold the two 16-byte halves together */
    for (int j = 0; j < 16; j++)
        out_key[j] = material[j] ^ material[j + 16];

    /* reject an all-zero key */
    uint32_t sum = 0;
    for (int j = 0; j < 16; j++)
        sum += out_key[j];
    return sum ? IGS_OK : IGS_FAIL;
}

/* ===================================================================== */
/* 2. Key slot table                                                     */
/* ===================================================================== */
/*
 * Slot 0 = cat-0, baked into the binary. Slots >= 1 = cat-1 / cat-2,
 * filled at runtime only after the licensing server delivers the keys.
 */
extern const uint8_t g_cat0KeyBlob[64];      /* 0xBC52FC */
static const uint8_t *g_secretKeyTable[256]; /* 0xD42450 */

static int igsecret_key_for_slot(int slot, uint8_t out_key[16])
{
    const uint8_t *blob = g_secretKeyTable[slot & 0xFF];
    if (slot == 0 && !blob)
        blob = g_secretKeyTable[0] = g_cat0KeyBlob;   /* lazy-bind cat-0 */
    if (!blob)
        return IGS_NO_KEY;                            /* cat-1/2 not ready */
    return igsecret_derive_key(out_key, blob);
}

/* ===================================================================== */
/* 3. Record decrypt                                                     */
/* ===================================================================== */
/*
 * Decrypt one EncStr into `out` (must hold enc->length bytes).
 * `out` is the *raw* plaintext -- callers that need an address or a
 * byte buffer run the decode step (igsecret_decode, see
 * recon/igods_static_inline_hook.c).
 */
static int igsecret_decrypt_one(const EncStr *enc, uint8_t *out)
{
    uint32_t flags = enc->flags;
    if (flags & ENC_DISABLED)
        return IGS_DISABLED;

    uint8_t key[16];
    int kr = igsecret_key_for_slot(ENC_KEY_ID(flags), key);
    if (kr != IGS_OK)
        return kr;

    if (!(flags & ENC_ENCRYPTED)) {          /* stored in clear */
        memcpy(out, enc->cipher, enc->length);
        return IGS_OK;
    }

    /* round length up to a whole 16-byte block (always adds 1..16) */
    size_t pad    = 16 - (enc->length & 0xF);
    size_t padlen = enc->length + pad;

    uint8_t *buf = malloc(padlen);
    if (!buf)
        return IGS_FAIL;
    memcpy(buf, enc->cipher, padlen);

    aes128_cbc_decrypt(key, enc->iv, buf, padlen);

    if (buf[padlen - 1] > 0x10) {            /* bad PKCS7-style pad */
        memset(buf, 0, padlen);
        free(buf);
        return IGS_PAD_ERR;
    }

    /* copy out, with the original's running checksum: a zero sum means
     * the plaintext was empty/all-zero -> treated as failure */
    uint32_t sum = 0;
    for (size_t i = 0; i < enc->length; i++) {
        out[i] = buf[i];
        sum    = (sum + buf[i]) & 0x1FFFF;
    }
    int rc = sum ? IGS_OK : IGS_FAIL;
    if (rc != IGS_OK)
        memset(out, 0, enc->length);

    memset(buf, 0, padlen);                  /* wipe scratch */
    free(buf);
    return rc;
}

/*
 * Public entry. The ENC_DOUBLE path of the original runs the decrypt
 * through a second buffer whose flags are masked (& ~0x1F) -- which
 * forces the second stage onto its plaintext-copy branch. So "double"
 * is one real decrypt plus a decoy copy; reproduced as a plain call.
 */
int IGSecret_decrypt(const EncStr *enc, void *out)
{
    return igsecret_decrypt_one(enc, (uint8_t *)out);
}
