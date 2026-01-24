/*
 * Copyright (c) 2025-2026 Microchip Technology Inc.
 * SPDX-License-Identifier: Apache-2.0
 *
 * MbedTLS SHA-256 ALT Implementation using ICM Hardware
 */

#include "mbedtls/build_info.h"

#if defined(MBEDTLS_SHA256_ALT)

#include "mbedtls/sha256.h"
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/cache.h>
#include <zephyr/linker/section_tags.h>

/* Include ICM hardware access */
#include <component/icm.h>
#include <component/mclk.h>

LOG_MODULE_REGISTER(sha256_alt, LOG_LEVEL_INF);

/* Undefine any conflicting macros before redefining */
#undef ICM_REGS
#define ICM_REGS ((icm_registers_t *)0x42002C00)
#undef MCLK_REGS
#define MCLK_REGS ((mclk_registers_t *)0x40000800)

/* Define ICM RCFG macros if not already defined */
#ifndef ICM_RCFG_ALGO
#define ICM_RCFG_ALGO(value)   ((value) << 12)
#endif
#ifndef ICM_CFG_UALGO_SHA256_Val
#define ICM_CFG_UALGO_SHA256_Val 1
#endif
#ifndef ICM_CFG_UALGO_SHA224_Val
#define ICM_CFG_UALGO_SHA224_Val 4
#endif
#ifndef ICM_RCFG_EOM_Msk
#define ICM_RCFG_EOM_Msk (1 << 2)
#endif
#ifndef ICM_RCFG_RHIEN_Msk
#define ICM_RCFG_RHIEN_Msk (1 << 4)
#endif
#ifndef ICM_RCTRL_TRSIZE
#define ICM_RCTRL_TRSIZE(value) (value)
#endif

/* SHA-256 block and digest sizes */
#define SHA256_BLOCK_SIZE   64
#define SHA256_DIGEST_SIZE  32
#define SHA224_DIGEST_SIZE  28

/* ICM descriptor */
struct icm_desc {
    uint32_t raddr;
    uint32_t rcfg;
    uint32_t rctrl;
    uint32_t rnext;
} __aligned(64);

/* Static resources */
static struct icm_desc icm_descriptor __nocache __aligned(64);
static uint8_t icm_hash_area[32] __nocache __aligned(128);
static struct k_sem sha256_lock;
static bool sha256_alt_initialized = false;

static void cache_flush_range(const void *addr, size_t size)
{
#if defined(CONFIG_DCACHE)
    size_t line_size = sys_cache_data_line_size_get();

    if (line_size == 0U) {
        sys_cache_data_flush_range((void *)addr, size);
        return;
    }

    uintptr_t start = (uintptr_t)addr & ~(line_size - 1U);
    uintptr_t end = (uintptr_t)addr + size;
    end = (end + line_size - 1U) & ~(line_size - 1U);

    sys_cache_data_flush_range((void *)start, end - start);
#endif
}

static void cache_invd_range(const void *addr, size_t size)
{
#if defined(CONFIG_DCACHE)
    size_t line_size = sys_cache_data_line_size_get();

    if (line_size == 0U) {
        sys_cache_data_invd_range((void *)addr, size);
        return;
    }

    uintptr_t start = (uintptr_t)addr & ~(line_size - 1U);
    uintptr_t end = (uintptr_t)addr + size;
    end = (end + line_size - 1U) & ~(line_size - 1U);

    sys_cache_data_invd_range((void *)start, end - start);
#endif
}

static void cache_flush_invd_range(const void *addr, size_t size)
{
#if defined(CONFIG_DCACHE)
    size_t line_size = sys_cache_data_line_size_get();

    if (line_size == 0U) {
        sys_cache_data_flush_and_invd_range((void *)addr, size);
        return;
    }

    uintptr_t start = (uintptr_t)addr & ~(line_size - 1U);
    uintptr_t end = (uintptr_t)addr + size;
    end = (end + line_size - 1U) & ~(line_size - 1U);

    sys_cache_data_flush_and_invd_range((void *)start, end - start);
#endif
}

static void sha256_alt_init_once(void)
{
    if (!sha256_alt_initialized) {
        k_sem_init(&sha256_lock, 1, 1);
        sha256_alt_initialized = true;
    }
}

static void icm_enable_clock(void)
{
    /* Enable both AHB and APBC clocks */
    MCLK_REGS->MCLK_AHBMASK |= MCLK_AHBMASK_ICM_Msk;
    MCLK_REGS->MCLK_APBCMASK |= MCLK_APBCMASK_ICM_Msk;
}

static void icm_reset(void)
{
    /* Disable ICM */
    ICM_REGS->ICM_CTRL = ICM_CTRL_DISABLE_Msk;
    k_busy_wait(100);

    /* Software reset */
    ICM_REGS->ICM_CTRL = ICM_CTRL_SWRST_Msk;
    k_busy_wait(1000);

    /* Wait for reset to complete */
    int timeout = 100;
    while ((ICM_REGS->ICM_SR != 0) && (timeout-- > 0)) {
        k_busy_wait(100);
    }

    /* Clear pending interrupts */
    (void)ICM_REGS->ICM_ISR;
}

static int icm_compute_hash(const uint8_t *data, size_t len, uint8_t *hash, int is224)
{
    uint32_t timeout = 100000;
    struct icm_desc *desc = sys_cache_uncached_ptr_get(&icm_descriptor);
    uint8_t *hash_area = sys_cache_uncached_ptr_get(icm_hash_area);
    const uint8_t *data_area = sys_cache_uncached_ptr_get((void *)data);

    icm_enable_clock();
    icm_reset();

    /* Soft reset ICM */
    ICM_REGS->ICM_CTRL = ICM_CTRL_SWRST_Msk;
    while ((ICM_REGS->ICM_SR & ICM_SR_ENABLE_Msk) && --timeout) {
        k_busy_wait(1);
    }
    if (timeout == 0) {
        return -1;
    }

    /* Clear hash area */
    memset(hash_area, 0, sizeof(icm_hash_area));

    /* Setup descriptor */
    desc->raddr = (uint32_t)data_area;
    desc->rcfg = ICM_RCFG_ALGO(is224 ? ICM_CFG_UALGO_SHA224_Val : ICM_CFG_UALGO_SHA256_Val) |
                 ICM_RCFG_EOM_Msk;
    desc->rctrl = ICM_RCTRL_TRSIZE((len / SHA256_BLOCK_SIZE) - 1);
    desc->rnext = 0;

    cache_flush_range(data_area, len);
    cache_flush_range(desc, sizeof(*desc));
    cache_invd_range(hash_area, sizeof(icm_hash_area));


    /* Configure ICM */
    ICM_REGS->ICM_DSCR = (uint32_t)desc;
    ICM_REGS->ICM_HASH = (uint32_t)hash_area;
    ICM_REGS->ICM_CFG = ICM_CFG_SLBDIS_Msk |
                        (is224 ? ICM_CFG_UALGO_SHA224 : ICM_CFG_UALGO_SHA256);

    /* Enable region 0 */
    ICM_REGS->ICM_CTRL = ICM_CTRL_RMEN(1);

    /* Enable ICM */
    ICM_REGS->ICM_CTRL = ICM_CTRL_ENABLE_Msk;

    /* Wait for completion */
    timeout = 100000;
    while (timeout-- > 0) {
        uint32_t isr = ICM_REGS->ICM_ISR;
        if (isr & ICM_ISR_RHC(1)) {
            break;
        }
        if (isr & ICM_ISR_URAD_Msk) {
            return -1;
        }
        k_busy_wait(10);
    }

    /* Disable ICM */
    ICM_REGS->ICM_CTRL = ICM_CTRL_DISABLE_Msk;

    if (timeout == 0) {
        return -1;
    }

    cache_flush_invd_range(hash_area, sizeof(icm_hash_area));


    /* Copy result - ICM stores words in little-endian, extract bytes LSB first */
    size_t digest_size = is224 ? SHA224_DIGEST_SIZE : SHA256_DIGEST_SIZE;
    for (size_t i = 0; i < digest_size / 4; i++) {
        uint32_t word = ((uint32_t *)hash_area)[i];
        hash[i * 4 + 0] = word & 0xFF;
        hash[i * 4 + 1] = (word >> 8) & 0xFF;
        hash[i * 4 + 2] = (word >> 16) & 0xFF;
        hash[i * 4 + 3] = (word >> 24) & 0xFF;
    }

    return 0;
}

/* Add SHA-256 padding to data */
static size_t sha256_add_padding(uint8_t *output, const uint8_t *input, 
                                  size_t input_len, size_t output_size)
{
    size_t padded_len = ((input_len + 9 + 63) / 64) * 64;
    
    if (padded_len > output_size) {
        return 0;
    }

    memset(output, 0, padded_len);
    memcpy(output, input, input_len);
    output[input_len] = 0x80;

    /* Append length in bits (big-endian) */
    uint64_t bit_len = (uint64_t)input_len * 8;
    output[padded_len - 8] = (bit_len >> 56) & 0xFF;
    output[padded_len - 7] = (bit_len >> 48) & 0xFF;
    output[padded_len - 6] = (bit_len >> 40) & 0xFF;
    output[padded_len - 5] = (bit_len >> 32) & 0xFF;
    output[padded_len - 4] = (bit_len >> 24) & 0xFF;
    output[padded_len - 3] = (bit_len >> 16) & 0xFF;
    output[padded_len - 2] = (bit_len >> 8) & 0xFF;
    output[padded_len - 1] = bit_len & 0xFF;

    return padded_len;
}

/*
 * MbedTLS SHA-256 ALT API Implementation
 */

void mbedtls_sha256_init(mbedtls_sha256_context *ctx)
{
    sha256_alt_init_once();
    memset(ctx, 0, sizeof(*ctx));
}

void mbedtls_sha256_free(mbedtls_sha256_context *ctx)
{
    if (ctx != NULL) {
        memset(ctx, 0, sizeof(*ctx));
    }
}

void mbedtls_sha256_clone(mbedtls_sha256_context *dst,
                          const mbedtls_sha256_context *src)
{
    *dst = *src;
}

int mbedtls_sha256_starts(mbedtls_sha256_context *ctx, int is224)
{
    ctx->buffer_len = 0;
    ctx->total_len = 0;
    ctx->is224 = is224;
    ctx->initialized = 1;
    return 0;
}

int mbedtls_sha256_update(mbedtls_sha256_context *ctx,
                          const unsigned char *input, size_t ilen)
{
    if (ctx->buffer_len + ilen > sizeof(ctx->buffer)) {
        /* Buffer overflow - this simple implementation only handles
         * data that fits in the buffer. For larger data, we'd need
         * to process in chunks. */
        return -1;
    }

    memcpy(ctx->buffer + ctx->buffer_len, input, ilen);
    ctx->buffer_len += ilen;
    ctx->total_len += ilen;

    return 0;
}

int mbedtls_sha256_finish(mbedtls_sha256_context *ctx,
                          unsigned char *output)
{
    static uint8_t padded_data[256] __nocache __aligned(64);
    size_t padded_len;
    int ret;
    uint8_t *padded_uncached = sys_cache_uncached_ptr_get(padded_data);

    LOG_DBG("ICM HW (ALT): SHA-%s hash (%zu bytes)",
            ctx->is224 ? "224" : "256", ctx->buffer_len);

    k_sem_take(&sha256_lock, K_FOREVER);

    /* Add padding */
    padded_len = sha256_add_padding(padded_uncached, ctx->buffer,
                                    ctx->buffer_len, sizeof(padded_data));
    if (padded_len == 0) {
        k_sem_give(&sha256_lock);
        return -1;
    }

    /* Compute hash using ICM hardware */
    ret = icm_compute_hash(padded_uncached, padded_len, output, ctx->is224);

    k_sem_give(&sha256_lock);

    return ret;
}

/* Note: mbedtls_sha256() convenience wrapper is provided by MbedTLS library
 * and will call our ALT implementations above. Do not redefine it here. */

#endif /* MBEDTLS_SHA256_ALT */
