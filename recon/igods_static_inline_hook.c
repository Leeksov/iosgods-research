/*
 * igods_static_inline_hook.c
 *
 * Clean-room C reconstruction of the iGods "StaticInlineHook" runtime
 * patch engine inside SimCityBuildIt.dylib. Rebuilt from Hex-Rays
 * pseudocode of:
 *
 *   +[APColorModifier BsfowpyFwNjJVAWestDJX]   page-batched applier
 *   sub_BA74                                   single-record install
 *   sub_1097C                                  single-record restore
 *   sub_91D258                                 mach_vm_write primitive
 *   sub_14DA4 / IGSecret_decrypt               encrypted patch records
 *
 * RE documentation output. The original patches only the calling task
 * (mach_task_self_) -- this reconstruction does the same. See
 * docs/igods_patch_engine.md for the static (IPA-baked) half.
 */

#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <ctype.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ===================================================================== */
/* 1. Encrypted patch record  (IGSecret "EncStr")                        */
/* ===================================================================== */
/*
 * The cheat never stores a target address or patch bytes in clear. Each
 * is an EncStr blob: AES-128-CBC ciphertext + a flags word that says how
 * to interpret the plaintext. Layout per igods_RE.md S2.
 */
typedef struct __attribute__((packed)) {
    uint32_t length;     /* +0   plaintext length (bytes to allocate)    */
    uint32_t flags;      /* +4   see ENC_* below                         */
    uint8_t  iv[16];     /* +8   AES-128-CBC IV                          */
    uint8_t  cipher[];   /* +24  ciphertext                              */
} EncStr;

#define ENC_ADDR_SLOT  0x0200u  /* blob carries a target address        */
#define ENC_DATA_SLOT  0x0400u  /* blob carries patch / original bytes  */
#define ENC_HEX_TEXT   0x1000u  /* plaintext is an ASCII hex string     */
#define ENC_SWAP(f)    (1u << (((f) >> 16) & 3u))  /* endian group size */

/*
 * iGods crypto layer (igods_RE.md S2): AES-128-CBC, key selected by the
 * flags HIBYTE (key_id). cat-0 uses a baked key; cat-1/cat-2 need the
 * server-delivered keys. Returns 0 on success.
 */
extern int IGSecret_decrypt(const EncStr *blob, void *out /* length bytes */);

/*
 * Decrypt one EncStr and post-process into a freshly malloc'd buffer.
 * Caller frees. Returns NULL on failure.
 */
static void *igsecret_decode(const EncStr *blob, size_t *out_len)
{
    if (!blob)
        return NULL;

    void *buf = malloc(blob->length ? blob->length : 1);
    if (!buf)
        return NULL;
    if (IGSecret_decrypt(blob, buf) != 0) {          /* sub_14DA4 path  */
        free(buf);
        return NULL;
    }

    void  *out;
    size_t len;

    if (blob->flags & ENC_HEX_TEXT) {
        /* plaintext is "0x...."/"...." ASCII hex -> pack big-endian.
         * (the original additionally left-pads the buffer up to 8-byte
         * alignment for address slots; that only adds leading zero
         * bytes and does not change the decoded value.) */
        const char *s = buf;
        size_t n = strlen(s);
        size_t skip = (n > 2 && s[0] == '0' && tolower((unsigned char)s[1]) == 'x')
                          ? 2 : 0;
        n -= skip;
        size_t nbytes = (n + 1) / 2;
        uint8_t *raw = calloc(nbytes ? nbytes : 1, 1);
        for (size_t i = 0; i < n; i++) {
            int c = tolower((unsigned char)s[i + skip]);
            int v = (c >= '0' && c <= '9') ? c - '0'
                  : (c >= 'a' && c <= 'f') ? c - 'a' + 10
                                           : -1;
            if (v < 0) { free(raw); free(buf); return NULL; }
            if ((i + n) & 1)                          /* low  nibble */
                raw[i / 2] = (raw[i / 2] & 0xF0) | (uint8_t)v;
            else                                      /* high nibble */
                raw[i / 2] = (uint8_t)v << 4;
        }
        free(buf);
        out = raw;
        len = nbytes;
    } else {
        out = buf;
        len = blob->length;
    }

    /* byte-reverse within fixed-size groups (BE<->LE conversion).
     * address blobs use group 8; data blobs use group 1 (no-op). */
    unsigned g = ENC_SWAP(blob->flags);
    if (g >= 2) {
        uint8_t *p = out;
        for (size_t i = 0; i + g <= len; i += g)
            for (unsigned k = 0; k < g / 2; k++) {
                uint8_t t = p[i + k];
                p[i + k] = p[i + g - k - 1];
                p[i + g - k - 1] = t;
            }
    }

    *out_len = len;
    return out;
}

/* ===================================================================== */
/* 2. Memory write primitive  (the VM sequence)                          */
/* ===================================================================== */
/*
 * mach_vm_region(flavor 9) -> vm_protect(R|W|COPY) -> vm_write -> restore.
 * The VM_PROT_COPY bit forces copy-on-write, so even shared / clean code
 * pages become privately writable. Identical in every applier.
 */
#define VM_RWCOPY (VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY) /* 0x13 */

static bool igods_vm_write_region(vm_address_t dest,
                                  const void *src, vm_size_t len)
{
    vm_map_t task = mach_task_self();

    /* query the protection of the region covering dest */
    vm_prot_t prot = VM_PROT_READ | VM_PROT_EXECUTE;             /* 5: fallback */
    mach_vm_address_t r_addr = dest;
    mach_vm_size_t    r_size = len;
    vm_region_basic_info_data_64_t info;                        /* 9 ints */
    mach_msg_type_number_t cnt = VM_REGION_BASIC_INFO_COUNT_64; /* 9 */
    mach_port_t object_name = MACH_PORT_NULL;
    if (mach_vm_region(task, &r_addr, &r_size, VM_REGION_BASIC_INFO_64,
                       (vm_region_info_t)&info, &cnt, &object_name) == KERN_SUCCESS)
        prot = info.protection;

    bool already_writable = (prot & VM_PROT_WRITE) != 0;

    if (!already_writable &&
        vm_protect(task, dest, len, FALSE, VM_RWCOPY) != KERN_SUCCESS)
        return false;

    if (vm_write(task, dest, (vm_offset_t)src,
                 (mach_msg_type_number_t)len) != KERN_SUCCESS)
        return false;

    if (!already_writable)
        vm_protect(task, dest, len, FALSE, prot);   /* restore */
    return true;
}

/* sub_91D258: the Swift-side throwing primitive -- a thin mach_vm_write. */
static kern_return_t igods_mach_vm_write(mach_vm_address_t dest,
                                         const void *src, size_t len)
{
    return mach_vm_write(mach_task_self(), dest,
                         (vm_offset_t)src, (mach_msg_type_number_t)len);
}

/* ===================================================================== */
/* 3. Write dispatch:  capture / MSHookMemory / direct                   */
/* ===================================================================== */
/*
 * Every applier flushes through this 3-way switch:
 *   (1) capture  -- a collector is registered: record {addr,data},
 *                   touch nothing. Original looks it up in
 *                   [[NSThread currentThread] threadDictionary][key].
 *   (2) MSHookMemory -- dead in this build (supportMsHookMemory == 0).
 *   (3) direct   -- the mach VM write sequence above.
 */
typedef void (*igods_patch_collector)(vm_address_t addr,
                                      const void *data, size_t len);
static igods_patch_collector g_collector;            /* capture mode */

static bool igods_support_ms_hook_memory(void) { return false; }

typedef void (*ms_hook_memory_fn)(vm_address_t, const void *, size_t);
static ms_hook_memory_fn igods_ms_hook_memory_fn(void) { return NULL; }

static bool igods_apply_region(vm_address_t addr, const void *data, size_t len)
{
    if (g_collector) {                                  /* (1) capture  */
        g_collector(addr, data, len);
        return true;
    }
    if (igods_support_ms_hook_memory()) {               /* (2) MSHook   */
        ms_hook_memory_fn f = igods_ms_hook_memory_fn();
        if (f) { f(addr, data, len); return true; }
    }
    return igods_vm_write_region(addr, data, len);      /* (3) direct   */
}

/* ===================================================================== */
/* 4. Page-batched applier   +[APColorModifier BsfowpyFwNjJVAWestDJX]    */
/* ===================================================================== */
/*
 * Groups patch records by page: reads each target page whole into a
 * scratch buffer, splices in every patch landing on that page, then
 * writes the page back. A patch crossing a page boundary is split
 * across two consecutive page writes. The original wraps the scratch
 * buffer in an NSData(noCopy) and re-reads it on each flush; here we
 * pass (ptr,len) directly.
 *
 * Records MUST be ordered so that records on the same page are
 * contiguous (the original relies on the caller's array order).
 */
typedef struct {
    vm_address_t address;
    const void  *data;
    size_t       len;
} PatchRec;

void igods_apply_patches(const PatchRec *recs, size_t n)
{
    if (n == 0)
        return;

    size_t   pg      = (size_t)getpagesize();
    uint8_t *scratch = malloc(pg);
    vm_address_t cur = (vm_address_t)-1;        /* page now in scratch */

    for (size_t i = 0; i < n; i++) {
        vm_address_t base = recs[i].address & ~(vm_address_t)(pg - 1);

        if (cur == (vm_address_t)-1 || cur != base) {
            if (cur != (vm_address_t)-1)
                igods_apply_region(cur, scratch, pg);    /* flush prev */
            cur = base;
            memcpy(scratch, (void *)base, pg);           /* load page  */
        }

        size_t off  = recs[i].address - base;
        size_t room = pg - off;

        if (recs[i].len <= room) {
            memcpy(scratch + off, recs[i].data, recs[i].len);
        } else {
            /* patch straddles the page boundary */
            memcpy(scratch + off, recs[i].data, room);
            igods_apply_region(cur, scratch, pg);        /* flush page */
            cur = base + pg;
            memcpy(scratch, (void *)(base + pg), pg);    /* load next  */
            memcpy(scratch,
                   (const uint8_t *)recs[i].data + room,
                   recs[i].len - room);
        }
    }

    igods_apply_region(cur, scratch, pg);                /* final flush */
    free(scratch);
}

/* ===================================================================== */
/* 5. Single-record appliers   sub_BA74 (install) / sub_1097C (restore)  */
/* ===================================================================== */
/*
 * A StaticInlineHook record is a triple of EncStr blobs:
 *   address      -- where to write          (ENC_ADDR_SLOT)
 *   patchData    -- the hook bytes          (ENC_DATA_SLOT)
 *   originalData -- saved original bytes    (ENC_DATA_SLOT)
 */
typedef struct {
    const EncStr *address;
    const EncStr *patchData;
    const EncStr *originalData;
} HookRecord;

/* sub_BA74: install -- decrypt patchData + address, write patch at addr. */
bool igods_hook_install(const HookRecord *h)
{
    size_t dlen;
    void *data = igsecret_decode(h->patchData, &dlen);
    if (!data)
        return false;

    size_t alen;
    void *abuf = igsecret_decode(h->address, &alen);
    if (!abuf) { free(data); return false; }

    vm_address_t target = *(vm_address_t *)abuf;
    bool ok = igods_apply_region(target, data, dlen);

    free(abuf);
    free(data);
    return ok;
}

/* sub_1097C: uninstall -- decrypt address + originalData, restore bytes. */
bool igods_hook_restore(const HookRecord *h)
{
    size_t alen;
    void *abuf = igsecret_decode(h->address, &alen);
    if (!abuf)
        return false;

    vm_address_t target = *(vm_address_t *)abuf;

    size_t olen;
    void *orig = igsecret_decode(h->originalData, &olen);
    if (!orig) { free(abuf); return false; }

    bool ok = igods_apply_region(target, orig, olen);

    free(abuf);
    free(orig);
    return ok;
}

/* ===================================================================== */
/* 6. The arm64 redirect trampoline                                      */
/* ===================================================================== */
/*
 * The static (IPA-baked) half of the hook overwrites a 3-instruction
 * BRK cave with an indirect jump through a runtime-filled slot:
 *
 *      ADRP X17, #page(slot)
 *      LDR  X17, [X17, #off(slot)]
 *      BR   X17
 *
 * The slot stays 0 until the dylib writes the real handler pointer into
 * it (via the appliers above) -- so the trampoline is inert until then.
 * In SimCity: cave = 0x101D3E754, slot = 0x102BB6778.
 */
static void emit_redirect(uint32_t out[3], vm_address_t cave, vm_address_t slot)
{
    /* ADRP X17, slot : imm = (page(slot) - page(cave)) >> 12 */
    int64_t pd = ((int64_t)(slot & ~0xFFFLL) -
                  (int64_t)(cave & ~0xFFFLL)) >> 12;
    uint32_t immlo = (uint32_t)(pd & 3);
    uint32_t immhi = (uint32_t)((pd >> 2) & 0x7FFFF);
    out[0] = 0x90000011u | (immlo << 29) | (immhi << 5);   /* ADRP X17 */

    /* LDR X17, [X17, #(slot & 0xFFF)] : imm12 is the offset / 8 */
    uint32_t imm12 = (uint32_t)((slot & 0xFFF) >> 3);
    out[1] = 0xF9400231u | (imm12 << 10);                  /* LDR  X17,[X17,#imm] */

    out[2] = 0xD61F0220u;                                  /* BR   X17 */
}

/* Build the patch record set that installs one redirect, then arm it by
 * writing the handler pointer into the slot. Mirrors how the cheat turns
 * an inert baked-in cave into a live hook at runtime. */
bool igods_arm_redirect(vm_address_t cave, vm_address_t slot, void *handler)
{
    uint32_t tramp[3];
    emit_redirect(tramp, cave, slot);

    PatchRec recs[2] = {
        { cave, tramp,    sizeof(tramp)    },  /* 3-instr redirect into the cave */
        { slot, &handler, sizeof(handler)  },  /* handler pointer into the slot  */
    };
    igods_apply_patches(recs, 2);
    return true;
}
