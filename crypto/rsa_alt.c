/*
 * Copyright (c) 2025-2026 Microchip Technology Inc.
 * SPDX-License-Identifier: Apache-2.0
 *
 * MbedTLS RSA ALT Implementation using PUKCC Hardware
 *
 * This implements RSA operations using the PUKCC hardware accelerator
 * for modular exponentiation operations.
 */

#include "mbedtls/build_info.h"

#if defined(MBEDTLS_RSA_ALT)

#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#include "mbedtls/rsa.h"
#include "mbedtls/bignum.h"
#include "mbedtls/error.h"
#include "mbedtls/oid.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/constant_time.h"

#include <string.h>
#include <stdint.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/random/random.h>

/* PUKCC includes */
#include <security/pukcc/CryptoLib_typedef_pb.h>
#include <security/pukcc/CryptoLib_mapping_pb.h>
#include <security/pukcc/CryptoLib_cf_pb.h>
#include <security/pukcc/CryptoLib_Headers_pb.h>
#include <security/pukcc/CryptoLib_Hardware_pb.h>
#include <security/pukcc/CryptoLib_SelfTest_pb.h>
#include <security/pukcc/CryptoLib_ExpMod_pb.h>
#include <security/pukcc/CryptoLib_PrimeGen_pb.h>
#include <security/pukcc/CryptoLib_RedMod_pb.h>
#include <security/pukcc/CryptoLib_Rc_pb.h>

LOG_MODULE_REGISTER(rsa_alt, CONFIG_CRYPTO_LOG_LEVEL);

/* Fallback error code for hardware acceleration failure */
#ifndef MBEDTLS_ERR_RSA_HW_ACCEL_FAILED
#define MBEDTLS_ERR_RSA_HW_ACCEL_FAILED  MBEDTLS_ERR_RSA_PRIVATE_FAILED
#endif

/* Maximum RSA key size we support (in bytes) */
#define RSA_MAX_KEY_BYTES  256  /* 2048 bits */

/* Macro to convert bits to MPI limbs */
#define BITS_TO_LIMBS(i)  ((i) / (sizeof(mbedtls_mpi_uint) * 8) + \
                           (((i) % (sizeof(mbedtls_mpi_uint) * 8)) != 0))

/* PUKCC Crypto RAM base address */
#define PUKCC_CRYPTO_RAM_BASE  0x02011000
#define PUKCC_CRYPTO_RAM_SIZE  0x1000

static inline nu1 pukcc_ptr_to_nu1(const void *ptr)
{
    return (nu1)((uintptr_t)ptr - MSB_EXTENT_CRYPTORAM);
}

/* RSA ALT state - using local PUKCL_PARAM to avoid macro conflicts */
static struct {
    struct k_sem lock;
    PUKCL_PARAM pukcl_param;
    PPUKCL_PARAM p_param;
    bool clocks_enabled;
    bool initialized;
} rsa_alt_state = {
    .initialized = false,
    .clocks_enabled = false,
};

/* Forward declarations */
static void pukcc_reverse_bytes(uint8_t *dst, const uint8_t *src, size_t len);
static void pukcc_reverse_bytes_inplace(uint8_t *buf, size_t len);

/*
 * Helper: Enable PUKCC clocks
 * Note: PUKCC uses AHB bus, not APB - must use AHBMASK register
 */
static void pukcc_enable_clocks(void)
{
    if (rsa_alt_state.clocks_enabled) {
        return;
    }
    /* Enable PUKCC clock via MCLK AHBMASK (not APBCMASK!) */
    /* MCLK base = 0x40000800, AHBMASK offset = 0x10 */
    volatile uint32_t *mclk_ahbmask = (volatile uint32_t *)0x40000810;
    *mclk_ahbmask |= (1U << 20);  /* PUKCC bit in AHBMASK */
    rsa_alt_state.clocks_enabled = true;
    LOG_DBG("PUKCC AHB clock enabled");
}

/*
 * Helper: Initialize PUKCC hardware
 */
static int pukcc_init(void)
{
    int timeout;
    
    if (rsa_alt_state.initialized) {
        return 0;
    }

    k_sem_init(&rsa_alt_state.lock, 1, 1);
    pukcc_enable_clocks();

    /* Clear Crypto RAM */
    memset((void *)PUKCC_CRYPTO_RAM_BASE, 0, PUKCC_CRYPTO_RAM_SIZE);

    /* Self-test using local param struct */
    memset(&rsa_alt_state.pukcl_param, 0, sizeof(PUKCL_PARAM));
    rsa_alt_state.p_param = &rsa_alt_state.pukcl_param;
    
    vPUKCL_Process(SelfTest, rsa_alt_state.p_param);

    timeout = 1000;
    while (rsa_alt_state.p_param->PUKCL_Header.u2Status != PUKCL_OK && timeout > 0) {
        k_busy_wait(10);
        timeout--;
    }

    if (rsa_alt_state.p_param->PUKCL_Header.u2Status != PUKCL_OK) {
        LOG_ERR("PUKCC self-test failed: 0x%04x", 
                rsa_alt_state.p_param->PUKCL_Header.u2Status);
        return -EIO;
    }

    /* Verify self-test results */
    if (rsa_alt_state.p_param->P.PUKCL_SelfTest.u4CheckNum1 != 0x6E70DDD2 ||
        rsa_alt_state.p_param->P.PUKCL_SelfTest.u4CheckNum2 != 0x25C8D64F) {
        LOG_ERR("PUKCC self-test checksum mismatch");
        return -EIO;
    }

    rsa_alt_state.initialized = true;
    LOG_DBG("PUKCC RSA ALT initialized");
    return 0;
}


/*
 * Helper: Perform modular exponentiation using PUKCC
 * result = base^exp mod mod
 *
 * Memory layout matches working driver (mchp_pukcc_g1.c):
 *   - ModBase:    offset 0,              len + 4 bytes
 *   - CnsBase:    ModBase + len + 4,     len + 12 bytes
 *   - RBase:      CnsBase + len + 12,    64 bytes (RedMod workspace)
 *   - XBase:      RBase + 64,            len + 16 bytes (shared with RedMod XBase)
 *   - PrecompBase: XBase + len + 16,     3*(len+4) + 8 bytes
 *   - ExpBase:    PrecompBase + ...,     (exp_len + 4) bytes
 */
static int pukcc_expmod(const uint8_t *base, size_t base_len,
                        const uint8_t *exp, size_t exp_len,
                        const uint8_t *mod, size_t mod_len,
                        uint8_t *result, size_t result_len)
{
    int ret;
    uint8_t *crypto_ram = (uint8_t *)PUKCC_CRYPTO_RAM_BASE;
    PPUKCL_PARAM p;
    uint16_t status;

    /* Align lengths to 4 bytes as required by PUKCC */
    size_t modulo_len = ((mod_len + 3) / 4) * 4;
    size_t aligned_exp_len = ((exp_len + 3) / 4) * 4;
    size_t exp_total_len = aligned_exp_len + 4; /* supplemental LSB word */

    /* Calculate offsets matching working driver layout exactly */
    size_t mod_offset = 0;
    size_t cns_offset = mod_offset + modulo_len + 4;
    size_t r_offset = cns_offset + modulo_len + 12;
    size_t x_offset = r_offset + 64;  /* XBase shared for RedMod and ExpMod */
    size_t precomp_offset = x_offset + modulo_len + 16;
    size_t exp_offset = precomp_offset + 3 * (modulo_len + 4) + 8;

    /* Verify we have enough Crypto RAM */
    size_t total_size = exp_offset + exp_total_len + 4;
    if (total_size > PUKCC_CRYPTO_RAM_SIZE) {
        LOG_ERR("RSA key too large for Crypto RAM (%zu > %u)", 
                total_size, PUKCC_CRYPTO_RAM_SIZE);
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    ret = pukcc_init();
    if (ret != 0) {
        return MBEDTLS_ERR_RSA_HW_ACCEL_FAILED;
    }

    k_sem_take(&rsa_alt_state.lock, K_FOREVER);

    /* Clear Crypto RAM */
    memset(crypto_ram, 0, total_size);

    /* Step 1: Copy modulus to crypto RAM (little-endian) */
    memset(crypto_ram + mod_offset, 0, modulo_len + 4);
    pukcc_reverse_bytes(crypto_ram + mod_offset, mod, mod_len);

    /* Clear CNS and R areas */
    memset(crypto_ram + cns_offset, 0, modulo_len + 12);
    memset(crypto_ram + r_offset, 0, 64);
    memset(crypto_ram + x_offset, 0, (modulo_len * 2) + 8);  /* RedMod workspace */

    /*
     * Step 2: Compute reduction constant (Cns) using RedMod SETUP
     * This is REQUIRED before ExpMod per Microchip documentation
     */
    memset(&rsa_alt_state.pukcl_param, 0, sizeof(PUKCL_PARAM));
    p = &rsa_alt_state.pukcl_param;
    
    p->PUKCL_Header.u2Option = PUKCL_REDMOD_SETUP;
    p->PUKCL_Header.Specific.CarryIn = 0;
    p->PUKCL_Header.Specific.Gf2n = 0;
    p->P.PUKCL_RedMod.nu1ModBase = pukcc_ptr_to_nu1(crypto_ram + mod_offset);
    p->P.PUKCL_RedMod.nu1CnsBase = pukcc_ptr_to_nu1(crypto_ram + cns_offset);
    p->P.PUKCL_RedMod.nu1RBase = pukcc_ptr_to_nu1(crypto_ram + r_offset);
    p->P.PUKCL_RedMod.nu1XBase = pukcc_ptr_to_nu1(crypto_ram + x_offset);  /* Shared workspace */
    p->P.PUKCL_RedMod.u2ModLength = modulo_len;

    vPUKCL_Process(RedMod, p);

    status = p->PUKCL_Header.u2Status;
    if (status != PUKCL_OK) {
        LOG_ERR("PUKCC RedMod failed: 0x%04x", status);
        k_sem_give(&rsa_alt_state.lock);
        return MBEDTLS_ERR_RSA_HW_ACCEL_FAILED;
    }

    /* Step 3: Copy input data (little-endian in Crypto RAM) */
    memset(crypto_ram + x_offset, 0, modulo_len + 16);
    pukcc_reverse_bytes(crypto_ram + x_offset, base, base_len);

    /* Clear precomputation area */
    memset(crypto_ram + precomp_offset, 0, 3 * (modulo_len + 4) + 8);

    /*
     * Copy exponent with required padding:
     * - PUKCC expects exponent LSB at low addresses (little-endian)
     * - add mandatory supplemental zero word at low addresses
     */
    memset(crypto_ram + exp_offset, 0, exp_total_len);
    pukcc_reverse_bytes(crypto_ram + exp_offset + 4, exp, exp_len);

    /*
     * Step 4: Perform modular exponentiation (ExpMod)
     */
    memset(&rsa_alt_state.pukcl_param, 0, sizeof(PUKCL_PARAM));
    p = &rsa_alt_state.pukcl_param;
    
    p->PUKCL_Header.u2Option = PUKCL_EXPMOD_FASTRSA | 
                               PUKCL_EXPMOD_WINDOWSIZE_1 |
                               PUKCL_EXPMOD_EXPINPUKCCRAM;
    p->P.PUKCL_ExpMod.nu1ModBase = pukcc_ptr_to_nu1(crypto_ram + mod_offset);
    p->P.PUKCL_ExpMod.nu1CnsBase = pukcc_ptr_to_nu1(crypto_ram + cns_offset);
    p->P.PUKCL_ExpMod.nu1XBase = pukcc_ptr_to_nu1(crypto_ram + x_offset);
    p->P.PUKCL_ExpMod.nu1PrecompBase = pukcc_ptr_to_nu1(crypto_ram + precomp_offset);
    p->P.PUKCL_ExpMod.pfu1ExpBase = (pfu1)(crypto_ram + exp_offset);
    p->P.PUKCL_ExpMod.u2ModLength = modulo_len;
    p->P.PUKCL_ExpMod.u2ExpLength = aligned_exp_len;
    p->P.PUKCL_ExpMod.u1Blinding = 0;

    /* Execute ExpMod */
    vPUKCL_Process(ExpMod, p);

    status = p->PUKCL_Header.u2Status;
    if (status != PUKCL_OK) {
        LOG_ERR("PUKCC ExpMod failed: 0x%04x", status);
        k_sem_give(&rsa_alt_state.lock);
        return MBEDTLS_ERR_RSA_HW_ACCEL_FAILED;
    }

    /* Copy result (stored in X position) */
    memcpy(result, crypto_ram + x_offset, mod_len);

    k_sem_give(&rsa_alt_state.lock);
    return 0;
}

/*
 * Initialize an RSA context
 */
void mbedtls_rsa_init(mbedtls_rsa_context *ctx)
{
    if (ctx == NULL) {
        return;
    }

    memset(ctx, 0, sizeof(mbedtls_rsa_context));

    ctx->padding = MBEDTLS_RSA_PKCS_V15;
    ctx->hash_id = MBEDTLS_MD_NONE;

    mbedtls_mpi_init(&ctx->N);
    mbedtls_mpi_init(&ctx->E);
    mbedtls_mpi_init(&ctx->D);
    mbedtls_mpi_init(&ctx->P);
    mbedtls_mpi_init(&ctx->Q);
    mbedtls_mpi_init(&ctx->DP);
    mbedtls_mpi_init(&ctx->DQ);
    mbedtls_mpi_init(&ctx->QP);
    mbedtls_mpi_init(&ctx->RN);
    mbedtls_mpi_init(&ctx->RP);
    mbedtls_mpi_init(&ctx->RQ);
    mbedtls_mpi_init(&ctx->Vi);
    mbedtls_mpi_init(&ctx->Vf);

#if defined(MBEDTLS_THREADING_C)
    mbedtls_mutex_init(&ctx->mutex);
#endif
}

/*
 * Free an RSA context
 */
void mbedtls_rsa_free(mbedtls_rsa_context *ctx)
{
    if (ctx == NULL) {
        return;
    }

    mbedtls_mpi_free(&ctx->N);
    mbedtls_mpi_free(&ctx->E);
    mbedtls_mpi_free(&ctx->D);
    mbedtls_mpi_free(&ctx->P);
    mbedtls_mpi_free(&ctx->Q);
    mbedtls_mpi_free(&ctx->DP);
    mbedtls_mpi_free(&ctx->DQ);
    mbedtls_mpi_free(&ctx->QP);
    mbedtls_mpi_free(&ctx->RN);
    mbedtls_mpi_free(&ctx->RP);
    mbedtls_mpi_free(&ctx->RQ);
    mbedtls_mpi_free(&ctx->Vi);
    mbedtls_mpi_free(&ctx->Vf);

#if defined(MBEDTLS_THREADING_C)
    mbedtls_mutex_free(&ctx->mutex);
#endif

    memset(ctx, 0, sizeof(mbedtls_rsa_context));
}

/*
 * Set padding for an already initialized RSA context
 */
int mbedtls_rsa_set_padding(mbedtls_rsa_context *ctx, int padding,
                            mbedtls_md_type_t hash_id)
{
    if (ctx == NULL) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    if (padding != MBEDTLS_RSA_PKCS_V15 && padding != MBEDTLS_RSA_PKCS_V21) {
        return MBEDTLS_ERR_RSA_INVALID_PADDING;
    }

    ctx->padding = padding;
    ctx->hash_id = (int)hash_id;

    return 0;
}

/*
 * Get padding mode
 */
int mbedtls_rsa_get_padding_mode(const mbedtls_rsa_context *ctx)
{
    return ctx->padding;
}

/*
 * Get hash identifier
 */
int mbedtls_rsa_get_md_alg(const mbedtls_rsa_context *ctx)
{
    return ctx->hash_id;
}

/*
 * Get length in bytes of RSA modulus
 */
size_t mbedtls_rsa_get_len(const mbedtls_rsa_context *ctx)
{
    return ctx->len;
}

/*
 * Import core RSA parameters
 */
int mbedtls_rsa_import(mbedtls_rsa_context *ctx,
                       const mbedtls_mpi *N,
                       const mbedtls_mpi *P, const mbedtls_mpi *Q,
                       const mbedtls_mpi *D, const mbedtls_mpi *E)
{
    int ret = 0;

    if (ctx == NULL) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    if (N != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&ctx->N, N));
        ctx->len = mbedtls_mpi_size(&ctx->N);
    }

    if (P != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&ctx->P, P));
    }

    if (Q != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&ctx->Q, Q));
    }

    if (D != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&ctx->D, D));
    }

    if (E != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&ctx->E, E));
    }

cleanup:
    return ret;
}

/*
 * Import raw RSA parameters
 */
int mbedtls_rsa_import_raw(mbedtls_rsa_context *ctx,
                           unsigned char const *N, size_t N_len,
                           unsigned char const *P, size_t P_len,
                           unsigned char const *Q, size_t Q_len,
                           unsigned char const *D, size_t D_len,
                           unsigned char const *E, size_t E_len)
{
    int ret = 0;

    if (ctx == NULL) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    if (N != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&ctx->N, N, N_len));
        ctx->len = mbedtls_mpi_size(&ctx->N);
    }

    if (P != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&ctx->P, P, P_len));
    }

    if (Q != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&ctx->Q, Q, Q_len));
    }

    if (D != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&ctx->D, D, D_len));
    }

    if (E != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_read_binary(&ctx->E, E, E_len));
    }

cleanup:
    return ret;
}

/*
 * Compute RSA private exponent D from P, Q, E
 */
static int rsa_deduce_private_exponent(mbedtls_mpi *P, mbedtls_mpi *Q,
                                       mbedtls_mpi *E, mbedtls_mpi *D)
{
    int ret = 0;
    mbedtls_mpi P1, Q1, H, G;

    mbedtls_mpi_init(&P1);
    mbedtls_mpi_init(&Q1);
    mbedtls_mpi_init(&H);
    mbedtls_mpi_init(&G);

    /* P1 = P - 1 */
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(&P1, P, 1));
    /* Q1 = Q - 1 */
    MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(&Q1, Q, 1));
    /* H = (P-1) * (Q-1) = phi(N) for RSA */
    MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&H, &P1, &Q1));
    /* G = gcd(E, H) should be 1 */
    MBEDTLS_MPI_CHK(mbedtls_mpi_gcd(&G, E, &H));

    if (mbedtls_mpi_cmp_int(&G, 1) != 0) {
        ret = MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
        goto cleanup;
    }

    /* D = E^(-1) mod H */
    MBEDTLS_MPI_CHK(mbedtls_mpi_inv_mod(D, E, &H));

cleanup:
    mbedtls_mpi_free(&P1);
    mbedtls_mpi_free(&Q1);
    mbedtls_mpi_free(&H);
    mbedtls_mpi_free(&G);

    return ret;
}

/*
 * Complete an RSA context
 */
int mbedtls_rsa_complete(mbedtls_rsa_context *ctx)
{
    int ret = 0;
    int have_N, have_P, have_Q, have_D, have_E;
    mbedtls_mpi P1, Q1;

    if (ctx == NULL) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    have_N = (mbedtls_mpi_cmp_int(&ctx->N, 0) != 0);
    have_P = (mbedtls_mpi_cmp_int(&ctx->P, 0) != 0);
    have_Q = (mbedtls_mpi_cmp_int(&ctx->Q, 0) != 0);
    have_D = (mbedtls_mpi_cmp_int(&ctx->D, 0) != 0);
    have_E = (mbedtls_mpi_cmp_int(&ctx->E, 0) != 0);

    /* Compute N if we have P and Q */
    if (!have_N && have_P && have_Q) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&ctx->N, &ctx->P, &ctx->Q));
        ctx->len = mbedtls_mpi_size(&ctx->N);
        have_N = 1;
    }

    /* Compute D if we have P, Q, E */
    if (!have_D && have_P && have_Q && have_E) {
        MBEDTLS_MPI_CHK(rsa_deduce_private_exponent(&ctx->P, &ctx->Q,
                                                     &ctx->E, &ctx->D));
        have_D = 1;
    }

    /* Compute CRT parameters if we have P, Q, D */
    if (have_P && have_Q && have_D) {
        mbedtls_mpi_init(&P1);
        mbedtls_mpi_init(&Q1);

        /* DP = D mod (P-1) */
        MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(&P1, &ctx->P, 1));
        MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&ctx->DP, &ctx->D, &P1));

        /* DQ = D mod (Q-1) */
        MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(&Q1, &ctx->Q, 1));
        MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&ctx->DQ, &ctx->D, &Q1));

        /* QP = Q^(-1) mod P */
        MBEDTLS_MPI_CHK(mbedtls_mpi_inv_mod(&ctx->QP, &ctx->Q, &ctx->P));

        mbedtls_mpi_free(&P1);
        mbedtls_mpi_free(&Q1);
    }

cleanup:
    return ret;
}

/*
 * Export core RSA parameters
 */
int mbedtls_rsa_export(const mbedtls_rsa_context *ctx,
                       mbedtls_mpi *N, mbedtls_mpi *P, mbedtls_mpi *Q,
                       mbedtls_mpi *D, mbedtls_mpi *E)
{
    int ret = 0;

    if (ctx == NULL) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    if (N != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_copy(N, &ctx->N));
    }

    if (P != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_copy(P, &ctx->P));
    }

    if (Q != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_copy(Q, &ctx->Q));
    }

    if (D != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_copy(D, &ctx->D));
    }

    if (E != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_copy(E, &ctx->E));
    }

cleanup:
    return ret;
}

/*
 * Export raw RSA parameters
 */
int mbedtls_rsa_export_raw(const mbedtls_rsa_context *ctx,
                           unsigned char *N, size_t N_len,
                           unsigned char *P, size_t P_len,
                           unsigned char *Q, size_t Q_len,
                           unsigned char *D, size_t D_len,
                           unsigned char *E, size_t E_len)
{
    int ret = 0;

    if (ctx == NULL) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    if (N != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&ctx->N, N, N_len));
    }

    if (P != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&ctx->P, P, P_len));
    }

    if (Q != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&ctx->Q, Q, Q_len));
    }

    if (D != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&ctx->D, D, D_len));
    }

    if (E != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_write_binary(&ctx->E, E, E_len));
    }

cleanup:
    return ret;
}

/*
 * Export CRT parameters
 */
int mbedtls_rsa_export_crt(const mbedtls_rsa_context *ctx,
                           mbedtls_mpi *DP, mbedtls_mpi *DQ, mbedtls_mpi *QP)
{
    int ret = 0;

    if (ctx == NULL) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    if (DP != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_copy(DP, &ctx->DP));
    }

    if (DQ != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_copy(DQ, &ctx->DQ));
    }

    if (QP != NULL) {
        MBEDTLS_MPI_CHK(mbedtls_mpi_copy(QP, &ctx->QP));
    }

cleanup:
    return ret;
}

/* Helper: reverse byte order for PUKCC (big-endian to little-endian) */
static void pukcc_reverse_bytes(uint8_t *dst, const uint8_t *src, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        dst[i] = src[len - 1 - i];
    }
}

static void pukcc_reverse_bytes_inplace(uint8_t *buf, size_t len)
{
    for (size_t i = 0; i < len / 2; i++) {
        uint8_t tmp = buf[i];
        buf[i] = buf[len - 1 - i];
        buf[len - 1 - i] = tmp;
    }
}


/* Max of two values */
#define PUKCC_MAX(a, b) ((a) > (b) ? (a) : (b))

/*
 * Generate a prime number using PUKCC PrimeGen hardware
 * The prime will have exactly prime_bits bits (MSB set)
 *
 * Based on Microchip documentation for PrimeGen service:
 * - NBase must NOT be at offset 0 (at least 1 word from beginning)
 * - Need PUKCL_PRIMEGEN_TEST | PUKCL_EXPMOD_FASTRSA | PUKCL_EXPMOD_WINDOWSIZE_1
 * - nu1RBase is internal, not provided by user
 *
 * Memory layout (from Microchip docs):
 *   - NBase:       u2NLength + 4 bytes (NOT at start of Crypto RAM!)
 *   - CnsBase:     u2NLength + 12 bytes
 *   - RndBase:     max(u2NLength + 16, 64) bytes
 *   - PrecompBase: max(3*(u2NLength + 4), u2NLength + 72) + 8 bytes (for WINDOWSIZE_1)
 *   - ExpBase:     u2NLength + 4 bytes
 */
static int pukcc_generate_prime(mbedtls_mpi *prime, size_t prime_bits,
                                 int (*f_rng)(void *, unsigned char *, size_t),
                                 void *p_rng)
{
    int ret;
    size_t prime_len = (prime_bits + 7) / 8;
    int max_attempts = 500;
    int attempt;
    PPUKCL_PARAM p;
    uint16_t status;
    uint8_t candidate[128];  /* Max 1024-bit prime = 128 bytes */
    uint8_t reversed[128];

    if (prime_len > sizeof(candidate)) {
        LOG_ERR("Prime size %zu too large (max %zu)", prime_len, sizeof(candidate));
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    /* u2NLength must be >= 12, multiple of 4 */
    if (prime_len < 12) {
        LOG_ERR("Prime size %zu too small (min 12)", prime_len);
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    /* Align prime_len to 4 bytes as required by PUKCC */
    size_t u2NLength = ((prime_len + 3) / 4) * 4;

    /*
     * Memory layout in Crypto RAM (from Microchip PrimeGen documentation)
     * CRITICAL: NBase must NOT be at offset 0 - needs 1 word (4 bytes) before it
     */
    uint8_t *crypto_ram = (uint8_t *)PUKCC_CRYPTO_RAM_BASE;
    
    /* Calculate sizes per Microchip documentation */
    size_t n_size = u2NLength + 4;
    size_t cns_size = u2NLength + 12;
    size_t rnd_size = PUKCC_MAX(u2NLength + 16, 64);
    size_t precomp_size = PUKCC_MAX(3 * (u2NLength + 4), u2NLength + 72) + 8;
    size_t exp_size = u2NLength + 4;

    /* Calculate offsets - NBase must be at least 4 bytes from start */
    size_t n_offset = 4;  /* 1 word padding at start (REQUIRED per docs) */
    size_t cns_offset = n_offset + n_size;
    size_t rnd_offset = cns_offset + cns_size;
    size_t precomp_offset = rnd_offset + rnd_size;
    size_t exp_offset = precomp_offset + precomp_size;

    /* Verify we have enough Crypto RAM */
    size_t total_size = exp_offset + exp_size;
    if (total_size > PUKCC_CRYPTO_RAM_SIZE) {
        LOG_ERR("PrimeGen requires %zu bytes, only %u available", 
                total_size, PUKCC_CRYPTO_RAM_SIZE);
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    ret = pukcc_init();
    if (ret != 0) {
        LOG_ERR("PUKCC init failed: %d", ret);
        return MBEDTLS_ERR_RSA_HW_ACCEL_FAILED;
    }

    k_sem_take(&rsa_alt_state.lock, K_FOREVER);

    LOG_DBG("PrimeGen: %zu bits, u2NLength=%zu, total=%zu", 
            prime_bits, u2NLength, total_size);

    for (attempt = 1; attempt <= max_attempts; attempt++) {
        /* Generate random candidate */
        ret = f_rng(p_rng, candidate, prime_len);
        if (ret != 0) {
            LOG_ERR("RNG failed");
            k_sem_give(&rsa_alt_state.lock);
            return MBEDTLS_ERR_RSA_RNG_FAILED;
        }

        /* Ensure proper prime candidate:
         * - MSB set (ensures correct bit length)
         * - LSB set (ensures odd number)
         */
        candidate[0] |= 0x80;              /* Set MSB (big-endian: first byte) */
        candidate[prime_len - 1] |= 0x01;  /* Set LSB (big-endian: last byte) */

        /* Clear entire Crypto RAM workspace */
        memset(crypto_ram, 0, total_size);

        /* Copy candidate to NBase (reversed for little-endian PUKCC) */
        memset(reversed, 0, n_size);
        pukcc_reverse_bytes(reversed, candidate, prime_len);
        memcpy(crypto_ram + n_offset, reversed, u2NLength);

        /*
         * Call PrimeGen with TEST option to check if candidate is prime
         * Per Microchip docs, need TEST | FASTRSA | WINDOWSIZE options
         */
        memset(&rsa_alt_state.pukcl_param, 0, sizeof(PUKCL_PARAM));
        p = &rsa_alt_state.pukcl_param;

        /* Options: TEST mode + Fast RSA + Window size 1 */
        p->PUKCL_Header.u2Option = PUKCL_PRIMEGEN_TEST | 
                                   PUKCL_EXPMOD_FASTRSA | 
                                   PUKCL_EXPMOD_WINDOWSIZE_1;
        
        p->P.PUKCL_PrimeGen.nu1NBase = pukcc_ptr_to_nu1(crypto_ram + n_offset);
        p->P.PUKCL_PrimeGen.nu1CnsBase = pukcc_ptr_to_nu1(crypto_ram + cns_offset);
        p->P.PUKCL_PrimeGen.nu1RndBase = pukcc_ptr_to_nu1(crypto_ram + rnd_offset);
        p->P.PUKCL_PrimeGen.nu1PrecompBase = pukcc_ptr_to_nu1(crypto_ram + precomp_offset);
        p->P.PUKCL_PrimeGen.nu1ExpBase = pukcc_ptr_to_nu1(crypto_ram + exp_offset);
        /* nu1RBase is internal, not set by user per documentation */
        p->P.PUKCL_PrimeGen.u2NLength = u2NLength;
        p->P.PUKCL_PrimeGen.u1MillerRabinIterations = 8;  /* Security iterations */
        p->P.PUKCL_PrimeGen.u2MaxIncrement = 0;  /* Test mode: don't increment */

        /* Execute PrimeGen */
        vPUKCL_Process(PrimeGen, p);

        status = p->PUKCL_Header.u2Status;
        
        if (status == PUKCL_NUMBER_IS_PRIME) {
            /* Prime found! Convert back to MPI (use original candidate) */
            ret = mbedtls_mpi_read_binary(prime, candidate, prime_len);
            if (ret == 0) {
                LOG_DBG("PUKCC: Prime found at attempt %d", attempt);
                k_sem_give(&rsa_alt_state.lock);
                return 0;
            }
            LOG_ERR("Failed to read prime into MPI: %d", ret);
        } else if (status != PUKCL_NUMBER_IS_NOT_PRIME) {
            /* Unexpected error - log but continue trying */
            if (attempt <= 3) {
                LOG_WRN("PUKCC PrimeGen status: 0x%04x (attempt %d)", status, attempt);
            }
        }
        /* Not prime - try next random candidate */
    }

    LOG_ERR("PUKCC: Failed to generate prime after %d attempts", max_attempts);
    k_sem_give(&rsa_alt_state.lock);
    return MBEDTLS_ERR_RSA_KEY_GEN_FAILED;
}

/*
 * Check a public RSA key
 */
int mbedtls_rsa_check_pubkey(const mbedtls_rsa_context *ctx)
{
    if (ctx == NULL) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    if (mbedtls_mpi_cmp_int(&ctx->N, 0) == 0 ||
        mbedtls_mpi_cmp_int(&ctx->E, 0) == 0) {
        return MBEDTLS_ERR_RSA_KEY_CHECK_FAILED;
    }

    if ((ctx->N.p[0] & 1) == 0 || (ctx->E.p[0] & 1) == 0) {
        return MBEDTLS_ERR_RSA_KEY_CHECK_FAILED;
    }

    if (mbedtls_mpi_bitlen(&ctx->N) < 128) {
        return MBEDTLS_ERR_RSA_KEY_CHECK_FAILED;
    }

    if (mbedtls_mpi_bitlen(&ctx->E) < 2 ||
        mbedtls_mpi_cmp_mpi(&ctx->E, &ctx->N) >= 0) {
        return MBEDTLS_ERR_RSA_KEY_CHECK_FAILED;
    }

    return 0;
}

/*
 * Check a private RSA key
 */
int mbedtls_rsa_check_privkey(const mbedtls_rsa_context *ctx)
{
    if (ctx == NULL) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    if (mbedtls_rsa_check_pubkey(ctx) != 0) {
        return MBEDTLS_ERR_RSA_KEY_CHECK_FAILED;
    }

    if (mbedtls_mpi_cmp_int(&ctx->D, 0) == 0) {
        return MBEDTLS_ERR_RSA_KEY_CHECK_FAILED;
    }

    return 0;
}

/*
 * Check a public-private RSA key pair
 */
int mbedtls_rsa_check_pub_priv(const mbedtls_rsa_context *pub,
                               const mbedtls_rsa_context *prv)
{
    if (pub == NULL || prv == NULL) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    if (mbedtls_rsa_check_pubkey(pub) != 0 ||
        mbedtls_rsa_check_privkey(prv) != 0) {
        return MBEDTLS_ERR_RSA_KEY_CHECK_FAILED;
    }

    if (mbedtls_mpi_cmp_mpi(&pub->N, &prv->N) != 0 ||
        mbedtls_mpi_cmp_mpi(&pub->E, &prv->E) != 0) {
        return MBEDTLS_ERR_RSA_KEY_CHECK_FAILED;
    }

    return 0;
}

/*
 * RSA public key operation using PUKCC hardware
 * output = input^E mod N
 */
int mbedtls_rsa_public(mbedtls_rsa_context *ctx,
                       const unsigned char *input,
                       unsigned char *output)
{
    int ret;
    size_t key_len;
    size_t exp_len;
    uint8_t *buf_in = NULL;
    uint8_t *buf_exp = NULL;
    uint8_t *buf_mod = NULL;
    uint8_t *buf_out = NULL;

    if (ctx == NULL || input == NULL || output == NULL) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    key_len = ctx->len;

    if (key_len > RSA_MAX_KEY_BYTES) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    /* Allocate aligned buffers */
    buf_in = k_malloc(key_len);
    buf_exp = k_malloc(key_len);
    buf_mod = k_malloc(key_len);
    buf_out = k_malloc(key_len);

    if (!buf_in || !buf_exp || !buf_mod || !buf_out) {
        ret = MBEDTLS_ERR_MPI_ALLOC_FAILED;
        goto cleanup;
    }

    exp_len = mbedtls_mpi_size(&ctx->E);

    /* Copy input */
    memcpy(buf_in, input, key_len);

    /* Convert E to bytes */
    memset(buf_exp, 0, key_len);
    ret = mbedtls_mpi_write_binary(&ctx->E, buf_exp, exp_len);
    if (ret != 0) {
        goto cleanup;
    }

    /* Convert N to bytes */
    ret = mbedtls_mpi_write_binary(&ctx->N, buf_mod, key_len);
    if (ret != 0) {
        goto cleanup;
    }

    LOG_DBG("PUKCC HW (ALT): RSA %zu-bit public", key_len * 8);

    /* Perform modular exponentiation using PUKCC */
    ret = pukcc_expmod(buf_in, key_len,
                       buf_exp, exp_len,
                       buf_mod, key_len,
                       buf_out, key_len);

    if (ret == 0) {
        /* PUKCC returns little-endian; convert to big-endian for MbedTLS */
        pukcc_reverse_bytes_inplace(buf_out, key_len);
        memcpy(output, buf_out, key_len);
    }

cleanup:
    if (buf_in) k_free(buf_in);
    if (buf_exp) k_free(buf_exp);
    if (buf_mod) k_free(buf_mod);
    if (buf_out) k_free(buf_out);

    return ret;
}

/*
 * RSA private key operation using PUKCC hardware
 * output = input^D mod N
 */
int mbedtls_rsa_private(mbedtls_rsa_context *ctx,
                        int (*f_rng)(void *, unsigned char *, size_t),
                        void *p_rng,
                        const unsigned char *input,
                        unsigned char *output)
{
    int ret;
    size_t key_len;
    size_t exp_len;
    uint8_t *buf_in = NULL;
    uint8_t *buf_exp = NULL;
    uint8_t *buf_mod = NULL;
    uint8_t *buf_out = NULL;

    (void)f_rng;
    (void)p_rng;

    if (ctx == NULL || input == NULL || output == NULL) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    key_len = ctx->len;

    if (key_len > RSA_MAX_KEY_BYTES) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    /* Allocate aligned buffers */
    buf_in = k_malloc(key_len);
    buf_exp = k_malloc(key_len);
    buf_mod = k_malloc(key_len);
    buf_out = k_malloc(key_len);

    if (!buf_in || !buf_exp || !buf_mod || !buf_out) {
        ret = MBEDTLS_ERR_MPI_ALLOC_FAILED;
        goto cleanup;
    }

    exp_len = mbedtls_mpi_size(&ctx->D);

    /* Copy input */
    memcpy(buf_in, input, key_len);

    /* Convert D to bytes */
    memset(buf_exp, 0, key_len);
    ret = mbedtls_mpi_write_binary(&ctx->D, buf_exp, exp_len);
    if (ret != 0) {
        goto cleanup;
    }

    /* Convert N to bytes */
    ret = mbedtls_mpi_write_binary(&ctx->N, buf_mod, key_len);
    if (ret != 0) {
        goto cleanup;
    }

    LOG_DBG("PUKCC HW (ALT): RSA %zu-bit private", key_len * 8);

    /* Perform modular exponentiation using PUKCC */
    ret = pukcc_expmod(buf_in, key_len,
                       buf_exp, exp_len,
                       buf_mod, key_len,
                       buf_out, key_len);

    if (ret == 0) {
        /* PUKCC returns little-endian; convert to big-endian for MbedTLS */
        pukcc_reverse_bytes_inplace(buf_out, key_len);
        memcpy(output, buf_out, key_len);
    }

cleanup:
    if (buf_in) k_free(buf_in);
    if (buf_exp) {
        mbedtls_platform_zeroize(buf_exp, key_len);
        k_free(buf_exp);
    }
    if (buf_mod) k_free(buf_mod);
    if (buf_out) k_free(buf_out);

    return ret;
}

/*
 * Generate RSA key pair using PUKCC hardware
 * Uses PUKCC PrimeGen for prime generation and ExpMod for RSA operations
 */
int mbedtls_rsa_gen_key(mbedtls_rsa_context *ctx,
                        int (*f_rng)(void *, unsigned char *, size_t),
                        void *p_rng,
                        unsigned int nbits,
                        int exponent)
{
    int ret = 0;
    size_t prime_bits;
    int key_attempts = 0;
    int max_key_attempts = 10;
    mbedtls_mpi H, G, P1, Q1;

    if (ctx == NULL || f_rng == NULL) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    if (nbits < 128 || exponent < 3 || (exponent & 1) == 0) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    /* Limit key size */
    if (nbits > RSA_MAX_KEY_BYTES * 8) {
        LOG_ERR("RSA key size %u bits exceeds max %u bits", 
                nbits, RSA_MAX_KEY_BYTES * 8);
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    /* Each prime is half the key size */
    prime_bits = nbits / 2;

    LOG_DBG("RSA ALT: %u-bit keygen (PUKCC HW primes)", nbits);

    mbedtls_mpi_init(&H);
    mbedtls_mpi_init(&G);
    mbedtls_mpi_init(&P1);
    mbedtls_mpi_init(&Q1);

    /* Set public exponent E */
    MBEDTLS_MPI_CHK(mbedtls_mpi_lset(&ctx->E, exponent));

    /* Generate primes P and Q using PUKCC hardware */
    do {
        key_attempts++;
        if (key_attempts > max_key_attempts) {
            LOG_ERR("RSA keygen: too many attempts (%d)", key_attempts);
            ret = MBEDTLS_ERR_RSA_KEY_GEN_FAILED;
            goto cleanup;
        }

        /* Generate prime P using PUKCC hardware */
        LOG_DBG("Generating prime P (%zu bits) using PUKCC...", prime_bits);
        ret = pukcc_generate_prime(&ctx->P, prime_bits, f_rng, p_rng);
        if (ret != 0) {
            LOG_ERR("Failed to generate prime P: %d", ret);
            goto cleanup;
        }

        /* Generate prime Q using PUKCC hardware */
        LOG_DBG("Generating prime Q (%zu bits) using PUKCC...", prime_bits);
        ret = pukcc_generate_prime(&ctx->Q, prime_bits, f_rng, p_rng);
        if (ret != 0) {
            LOG_ERR("Failed to generate prime Q: %d", ret);
            goto cleanup;
        }

        /* Ensure P != Q */
        if (mbedtls_mpi_cmp_mpi(&ctx->P, &ctx->Q) == 0) {
            LOG_DBG("P == Q, regenerating...");
            continue;
        }

        /* Ensure P > Q for CRT optimization */
        if (mbedtls_mpi_cmp_mpi(&ctx->P, &ctx->Q) < 0) {
            mbedtls_mpi tmp;
            mbedtls_mpi_init(&tmp);
            MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&tmp, &ctx->P));
            MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&ctx->P, &ctx->Q));
            MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&ctx->Q, &tmp));
            mbedtls_mpi_free(&tmp);
        }

        /* Compute N = P * Q */
        MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&ctx->N, &ctx->P, &ctx->Q));
        ctx->len = mbedtls_mpi_size(&ctx->N);

        /* Check N has the right bit length */
        size_t actual_bits = mbedtls_mpi_bitlen(&ctx->N);
        if (actual_bits != nbits) {
            LOG_DBG("N has %zu bits, need %u, regenerating...", actual_bits, nbits);
            continue;
        }

        /* Compute phi(N) = (P-1)(Q-1) */
        MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(&P1, &ctx->P, 1));
        MBEDTLS_MPI_CHK(mbedtls_mpi_sub_int(&Q1, &ctx->Q, 1));
        MBEDTLS_MPI_CHK(mbedtls_mpi_mul_mpi(&H, &P1, &Q1));

        /* Check GCD(E, phi) = 1 */
        MBEDTLS_MPI_CHK(mbedtls_mpi_gcd(&G, &ctx->E, &H));

        if (mbedtls_mpi_cmp_int(&G, 1) != 0) {
            LOG_DBG("GCD(E, phi) != 1, regenerating...");
            continue;
        }

        break;  /* Valid primes found */

    } while (1);

    /* Compute D = E^(-1) mod phi(N) */
    MBEDTLS_MPI_CHK(mbedtls_mpi_inv_mod(&ctx->D, &ctx->E, &H));

    /* Compute CRT parameters */
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&ctx->DP, &ctx->D, &P1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_mod_mpi(&ctx->DQ, &ctx->D, &Q1));
    MBEDTLS_MPI_CHK(mbedtls_mpi_inv_mod(&ctx->QP, &ctx->Q, &ctx->P));

    /* Verify the key */
    ret = mbedtls_rsa_check_privkey(ctx);
    if (ret == 0) {
        LOG_DBG("RSA ALT: %u-bit key generated successfully (PUKCC HW)", nbits);
    }

cleanup:
    mbedtls_mpi_free(&H);
    mbedtls_mpi_free(&G);
    mbedtls_mpi_free(&P1);
    mbedtls_mpi_free(&Q1);

    if (ret != 0) {
        mbedtls_rsa_free(ctx);
        mbedtls_rsa_init(ctx);
    }

    return ret;
}

/*
 * Copy RSA context
 */
int mbedtls_rsa_copy(mbedtls_rsa_context *dst, const mbedtls_rsa_context *src)
{
    int ret = 0;

    if (dst == NULL || src == NULL) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    dst->len = src->len;
    dst->padding = src->padding;
    dst->hash_id = src->hash_id;

    MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&dst->N, &src->N));
    MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&dst->E, &src->E));
    MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&dst->D, &src->D));
    MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&dst->P, &src->P));
    MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&dst->Q, &src->Q));
    MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&dst->DP, &src->DP));
    MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&dst->DQ, &src->DQ));
    MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&dst->QP, &src->QP));
    MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&dst->RN, &src->RN));
    MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&dst->RP, &src->RP));
    MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&dst->RQ, &src->RQ));
    MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&dst->Vi, &src->Vi));
    MBEDTLS_MPI_CHK(mbedtls_mpi_copy(&dst->Vf, &src->Vf));

cleanup:
    return ret;
}

/* Include the rest of RSA functionality from MbedTLS default implementation */
/* These functions build on top of mbedtls_rsa_public/private which use PUKCC */

#if defined(MBEDTLS_PKCS1_V15)
#include "mbedtls/rsa.h"

/*
 * For PKCS1 v1.5 padding, we rely on the standard MbedTLS implementation
 * but the core modular exponentiation uses our PUKCC-accelerated
 * mbedtls_rsa_public() and mbedtls_rsa_private() functions.
 *
 * The encryption/decryption/sign/verify functions need to be implemented
 * here as they call the public/private operations.
 */

static int rsa_pkcs1_v15_encode(mbedtls_rsa_context *ctx,
                                mbedtls_md_type_t md_alg,
                                unsigned int hashlen,
                                const unsigned char *hash,
                                unsigned char *encoded,
                                size_t encoded_len)
{
    size_t nb_pad = encoded_len;
    size_t oid_size = 0;
    unsigned char *p = encoded;
    const char *oid = NULL;
    unsigned char md_size = 0;

    if (md_alg != MBEDTLS_MD_NONE) {
        md_size = mbedtls_md_get_size_from_type(md_alg);
        if (md_size == 0) {
            return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
        }

        if (mbedtls_oid_get_oid_by_md(md_alg, &oid, &oid_size) != 0) {
            return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
        }

        if (hashlen != md_size) {
            return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
        }

        /* Ensure 1-byte ASN.1 lengths and no overflow */
        if (8 + hashlen + oid_size >= 0x80 ||
            10 + hashlen < hashlen ||
            10 + hashlen + oid_size < 10 + hashlen) {
            return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
        }

        if (nb_pad < 10 + hashlen + oid_size) {
            return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
        }
        nb_pad -= 10 + hashlen + oid_size;
    } else {
        if (nb_pad < hashlen) {
            return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
        }
        nb_pad -= hashlen;
    }

    /* Need space for header (3 bytes) + at least 8 bytes padding */
    if (nb_pad < 3 + 8) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }
    nb_pad -= 3;

    /* PKCS#1 v1.5 signature padding */
    *p++ = 0x00;
    *p++ = MBEDTLS_RSA_SIGN;
    memset(p, 0xFF, nb_pad);
    p += nb_pad;
    *p++ = 0x00;

    if (md_alg == MBEDTLS_MD_NONE) {
        memcpy(p, hash, hashlen);
        return 0;
    }

    /* DigestInfo */
    *p++ = 0x30;  /* SEQUENCE */
    *p++ = (unsigned char)(0x08 + oid_size + hashlen);
    *p++ = 0x30;  /* SEQUENCE */
    *p++ = (unsigned char)(0x04 + oid_size);
    *p++ = 0x06;  /* OID */
    *p++ = (unsigned char)oid_size;
    memcpy(p, oid, oid_size);
    p += oid_size;
    *p++ = 0x05;  /* NULL */
    *p++ = 0x00;
    *p++ = 0x04;  /* OCTET STRING */
    *p++ = (unsigned char)hashlen;
    memcpy(p, hash, hashlen);
    p += hashlen;

    if (p != encoded + encoded_len) {
        mbedtls_platform_zeroize(encoded, encoded_len);
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    return 0;
}

static int rsa_pkcs1_v15_sign_raw(mbedtls_rsa_context *ctx,
                                 int (*f_rng)(void *, unsigned char *, size_t),
                                 void *p_rng,
                                 mbedtls_md_type_t md_alg,
                                 unsigned int hashlen,
                                 const unsigned char *hash,
                                 unsigned char *sig)
{
    int ret;

    ret = rsa_pkcs1_v15_encode(ctx, md_alg, hashlen, hash, sig, ctx->len);
    if (ret != 0) {
        return ret;
    }

    /* Use PUKCC for RSA private operation */
    return mbedtls_rsa_private(ctx, f_rng, p_rng, sig, sig);
}

int mbedtls_rsa_pkcs1_sign(mbedtls_rsa_context *ctx,
                           int (*f_rng)(void *, unsigned char *, size_t),
                           void *p_rng,
                           mbedtls_md_type_t md_alg,
                           unsigned int hashlen,
                           const unsigned char *hash,
                           unsigned char *sig)
{
    if (ctx->padding != MBEDTLS_RSA_PKCS_V15) {
        return MBEDTLS_ERR_RSA_INVALID_PADDING;
    }

    return rsa_pkcs1_v15_sign_raw(ctx, f_rng, p_rng, md_alg, hashlen, hash, sig);
}

int mbedtls_rsa_rsassa_pkcs1_v15_sign(mbedtls_rsa_context *ctx,
                                       int (*f_rng)(void *, unsigned char *, size_t),
                                       void *p_rng,
                                       mbedtls_md_type_t md_alg,
                                       unsigned int hashlen,
                                       const unsigned char *hash,
                                       unsigned char *sig)
{
    return rsa_pkcs1_v15_sign_raw(ctx, f_rng, p_rng, md_alg, hashlen, hash, sig);
}

static int rsa_pkcs1_v15_verify_raw(mbedtls_rsa_context *ctx,
                                   mbedtls_md_type_t md_alg,
                                   unsigned int hashlen,
                                   const unsigned char *hash,
                                   const unsigned char *sig)
{
    int ret = 0;
    size_t sig_len = ctx->len;
    unsigned char *decoded = NULL;
    unsigned char *expected = NULL;

    decoded = k_malloc(sig_len);
    expected = k_malloc(sig_len);
    if (decoded == NULL || expected == NULL) {
        ret = MBEDTLS_ERR_MPI_ALLOC_FAILED;
        goto cleanup;
    }

    ret = rsa_pkcs1_v15_encode(ctx, md_alg, hashlen, hash, expected, sig_len);
    if (ret != 0) {
        goto cleanup;
    }

    /* Use PUKCC for RSA public operation */
    ret = mbedtls_rsa_public(ctx, sig, decoded);
    if (ret != 0) {
        goto cleanup;
    }

    if (mbedtls_ct_memcmp(decoded, expected, sig_len) != 0) {
        ret = MBEDTLS_ERR_RSA_VERIFY_FAILED;
    }

cleanup:
    if (decoded) {
        mbedtls_platform_zeroize(decoded, sig_len);
        k_free(decoded);
    }
    if (expected) {
        mbedtls_platform_zeroize(expected, sig_len);
        k_free(expected);
    }
    return ret;
}

int mbedtls_rsa_pkcs1_verify(mbedtls_rsa_context *ctx,
                             mbedtls_md_type_t md_alg,
                             unsigned int hashlen,
                             const unsigned char *hash,
                             const unsigned char *sig)
{
    if (ctx->padding != MBEDTLS_RSA_PKCS_V15) {
        return MBEDTLS_ERR_RSA_INVALID_PADDING;
    }

    return rsa_pkcs1_v15_verify_raw(ctx, md_alg, hashlen, hash, sig);
}

int mbedtls_rsa_rsassa_pkcs1_v15_verify(mbedtls_rsa_context *ctx,
                                         mbedtls_md_type_t md_alg,
                                         unsigned int hashlen,
                                         const unsigned char *hash,
                                         const unsigned char *sig)
{
    return rsa_pkcs1_v15_verify_raw(ctx, md_alg, hashlen, hash, sig);
}

int mbedtls_rsa_pkcs1_encrypt(mbedtls_rsa_context *ctx,
                              int (*f_rng)(void *, unsigned char *, size_t),
                              void *p_rng,
                              size_t ilen,
                              const unsigned char *input,
                              unsigned char *output)
{
    size_t olen = ctx->len;
    size_t nb_pad;
    unsigned char *p = output;

    if (f_rng == NULL) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    if (olen < ilen + 11) {
        return MBEDTLS_ERR_RSA_BAD_INPUT_DATA;
    }

    nb_pad = olen - 3 - ilen;

    /* PKCS#1 v1.5 encryption padding */
    *p++ = 0x00;
    *p++ = 0x02;  /* Block type 2 for encryption */

    /* Generate random non-zero padding */
    while (nb_pad > 0) {
        unsigned char rnd;
        if (f_rng(p_rng, &rnd, 1) != 0) {
            return MBEDTLS_ERR_RSA_RNG_FAILED;
        }
        if (rnd != 0) {
            *p++ = rnd;
            nb_pad--;
        }
    }

    *p++ = 0x00;
    memcpy(p, input, ilen);

    /* Use PUKCC for RSA public operation */
    return mbedtls_rsa_public(ctx, output, output);
}

int mbedtls_rsa_rsaes_pkcs1_v15_encrypt(mbedtls_rsa_context *ctx,
                                         int (*f_rng)(void *, unsigned char *, size_t),
                                         void *p_rng,
                                         size_t ilen,
                                         const unsigned char *input,
                                         unsigned char *output)
{
    return mbedtls_rsa_pkcs1_encrypt(ctx, f_rng, p_rng, ilen, input, output);
}

int mbedtls_rsa_pkcs1_decrypt(mbedtls_rsa_context *ctx,
                              int (*f_rng)(void *, unsigned char *, size_t),
                              void *p_rng,
                              size_t *olen,
                              const unsigned char *input,
                              unsigned char *output,
                              size_t output_max_len)
{
    int ret;
    size_t sig_len = ctx->len;
    unsigned char *buf;
    unsigned char *p;
    size_t pad_count;

    buf = k_malloc(sig_len);
    if (buf == NULL) {
        return MBEDTLS_ERR_MPI_ALLOC_FAILED;
    }

    /* Use PUKCC for RSA private operation */
    ret = mbedtls_rsa_private(ctx, f_rng, p_rng, input, buf);
    if (ret != 0) {
        k_free(buf);
        return ret;
    }

    p = buf;

    /* Check PKCS#1 v1.5 padding */
    if (*p++ != 0x00 || *p++ != 0x02) {
        k_free(buf);
        return MBEDTLS_ERR_RSA_INVALID_PADDING;
    }

    /* Skip non-zero padding bytes */
    pad_count = 0;
    while (p < buf + sig_len && *p != 0x00) {
        p++;
        pad_count++;
    }

    if (p >= buf + sig_len || pad_count < 8) {
        k_free(buf);
        return MBEDTLS_ERR_RSA_INVALID_PADDING;
    }

    p++;  /* Skip 0x00 separator */

    *olen = buf + sig_len - p;

    if (*olen > output_max_len) {
        k_free(buf);
        return MBEDTLS_ERR_RSA_OUTPUT_TOO_LARGE;
    }

    memcpy(output, p, *olen);

    k_free(buf);
    return 0;
}

int mbedtls_rsa_rsaes_pkcs1_v15_decrypt(mbedtls_rsa_context *ctx,
                                         int (*f_rng)(void *, unsigned char *, size_t),
                                         void *p_rng,
                                         size_t *olen,
                                         const unsigned char *input,
                                         unsigned char *output,
                                         size_t output_max_len)
{
    return mbedtls_rsa_pkcs1_decrypt(ctx, f_rng, p_rng, olen, input, output, output_max_len);
}

#endif /* MBEDTLS_PKCS1_V15 */

#if defined(MBEDTLS_PKCS1_V21)
/* OAEP and PSS implementations would go here */
/* For now, return not supported */

int mbedtls_rsa_rsaes_oaep_encrypt(mbedtls_rsa_context *ctx,
                                    int (*f_rng)(void *, unsigned char *, size_t),
                                    void *p_rng,
                                    const unsigned char *label, size_t label_len,
                                    size_t ilen,
                                    const unsigned char *input,
                                    unsigned char *output)
{
    (void)ctx; (void)f_rng; (void)p_rng; (void)label; (void)label_len;
    (void)ilen; (void)input; (void)output;
    return MBEDTLS_ERR_PLATFORM_FEATURE_UNSUPPORTED;
}

int mbedtls_rsa_rsaes_oaep_decrypt(mbedtls_rsa_context *ctx,
                                    int (*f_rng)(void *, unsigned char *, size_t),
                                    void *p_rng,
                                    const unsigned char *label, size_t label_len,
                                    size_t *olen,
                                    const unsigned char *input,
                                    unsigned char *output,
                                    size_t output_max_len)
{
    (void)ctx; (void)f_rng; (void)p_rng; (void)label; (void)label_len;
    (void)olen; (void)input; (void)output; (void)output_max_len;
    return MBEDTLS_ERR_PLATFORM_FEATURE_UNSUPPORTED;
}

int mbedtls_rsa_rsassa_pss_sign_ext(mbedtls_rsa_context *ctx,
                                     int (*f_rng)(void *, unsigned char *, size_t),
                                     void *p_rng,
                                     mbedtls_md_type_t md_alg,
                                     unsigned int hashlen,
                                     const unsigned char *hash,
                                     int saltlen,
                                     unsigned char *sig)
{
    (void)ctx; (void)f_rng; (void)p_rng; (void)md_alg; (void)hashlen;
    (void)hash; (void)saltlen; (void)sig;
    return MBEDTLS_ERR_PLATFORM_FEATURE_UNSUPPORTED;
}

int mbedtls_rsa_rsassa_pss_sign(mbedtls_rsa_context *ctx,
                                 int (*f_rng)(void *, unsigned char *, size_t),
                                 void *p_rng,
                                 mbedtls_md_type_t md_alg,
                                 unsigned int hashlen,
                                 const unsigned char *hash,
                                 unsigned char *sig)
{
    (void)ctx; (void)f_rng; (void)p_rng; (void)md_alg; (void)hashlen;
    (void)hash; (void)sig;
    return MBEDTLS_ERR_PLATFORM_FEATURE_UNSUPPORTED;
}

int mbedtls_rsa_rsassa_pss_verify_ext(mbedtls_rsa_context *ctx,
                                       mbedtls_md_type_t md_alg,
                                       unsigned int hashlen,
                                       const unsigned char *hash,
                                       mbedtls_md_type_t mgf1_hash_id,
                                       int expected_salt_len,
                                       const unsigned char *sig)
{
    (void)ctx; (void)md_alg; (void)hashlen; (void)hash;
    (void)mgf1_hash_id; (void)expected_salt_len; (void)sig;
    return MBEDTLS_ERR_PLATFORM_FEATURE_UNSUPPORTED;
}

int mbedtls_rsa_rsassa_pss_verify(mbedtls_rsa_context *ctx,
                                   mbedtls_md_type_t md_alg,
                                   unsigned int hashlen,
                                   const unsigned char *hash,
                                   const unsigned char *sig)
{
    (void)ctx; (void)md_alg; (void)hashlen; (void)hash; (void)sig;
    return MBEDTLS_ERR_PLATFORM_FEATURE_UNSUPPORTED;
}

#endif /* MBEDTLS_PKCS1_V21 */

#endif /* MBEDTLS_RSA_ALT */
