/*
 * Copyright (c) 2025-2026 Microchip Technology Inc.
 * SPDX-License-Identifier: Apache-2.0
 *
 * MbedTLS ECDSA ALT Implementation using PUKCC Hardware
 *
 * Implements ECDSA sign and verify operations using the PUKCC hardware
 * accelerator for P-256 (secp256r1) curve.
 */

/* Allow access to private members for ALT implementation */
#define MBEDTLS_ALLOW_PRIVATE_ACCESS

#include "mbedtls/build_info.h"

#if defined(MBEDTLS_ECDSA_SIGN_ALT) || defined(MBEDTLS_ECDSA_VERIFY_ALT)

#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/error.h"
#include <string.h>
#include <zephyr/kernel.h>
#include <zephyr/logging/log.h>
#include <zephyr/random/random.h>

/* Define HW accel error code - use internal error as fallback */
#ifndef MBEDTLS_ERR_ECP_HW_ACCEL_FAILED
#define MBEDTLS_ERR_ECP_HW_ACCEL_FAILED MBEDTLS_ERR_ECP_ALLOC_FAILED
#endif

/* Include PUKCC CryptoLib headers */
#include <security/pukcc/CryptoLib_typedef_pb.h>
#include <security/pukcc/CryptoLib_mapping_pb.h>
#include <security/pukcc/CryptoLib_cf_pb.h>
#include <security/pukcc/CryptoLib_Headers_pb.h>
#include <security/pukcc/CryptoLib_Hardware_pb.h>

LOG_MODULE_REGISTER(ecdsa_alt, LOG_LEVEL_INF);

/* PUKCC memory layout constants */
#define PUKCC_ECC_PARAM_LEN   32u
#define PUKCC_PADDING         4u
#define PUKCC_PARAM_RAM_LEN   (PUKCC_ECC_PARAM_LEN + PUKCC_PADDING)
#define PUKCC_BASE_CRYPTO_RAM 0x02011000u

/* MCLK register access */
#define MCLK_AHBMASK_REG    (*(volatile uint32_t *)(0x40000800 + 0x10))

/* P-256 curve parameters (big-endian) */
static const uint8_t curve_p256_a[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfc,
};

static const uint8_t curve_p256_p[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
};

static const uint8_t curve_p256_gx[32] = {
    0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47,
    0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
    0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0,
    0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
};

static const uint8_t curve_p256_gy[32] = {
    0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b,
    0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
    0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce,
    0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
};

static const uint8_t curve_p256_n[32] = {
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
    0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
};

static const uint8_t curve_p256_one[32] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
};

/* ECDSA Generate memory layout */
#define BASE_ECDSAG_MODULO       PUKCC_BASE_CRYPTO_RAM
#define BASE_ECDSAG_CNS          (BASE_ECDSAG_MODULO + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAG_ORDER        (BASE_ECDSAG_CNS + PUKCC_PARAM_RAM_LEN + 8)
#define BASE_ECDSAG_PRIVATE_KEY  (BASE_ECDSAG_ORDER + PUKCC_PARAM_RAM_LEN + 8)
#define BASE_ECDSAG_SCALAR       (BASE_ECDSAG_PRIVATE_KEY + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAG_HASH         (BASE_ECDSAG_SCALAR + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAG_POINT_A      (BASE_ECDSAG_HASH + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAG_POINT_A_X    (BASE_ECDSAG_POINT_A)
#define BASE_ECDSAG_POINT_A_Y    (BASE_ECDSAG_POINT_A_X + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAG_POINT_A_Z    (BASE_ECDSAG_POINT_A_Y + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAG_A            (BASE_ECDSAG_POINT_A_Z + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAG_WORKSPACE    (BASE_ECDSAG_A + PUKCC_PARAM_RAM_LEN)

/* ECDSA Verify memory layout */
#define BASE_ECDSAV_MODULO       PUKCC_BASE_CRYPTO_RAM
#define BASE_ECDSAV_CNS          (BASE_ECDSAV_MODULO + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAV_ORDER        (BASE_ECDSAV_CNS + PUKCC_PARAM_RAM_LEN + 8)
#define BASE_ECDSAV_SIGNATURE    (BASE_ECDSAV_ORDER + PUKCC_PARAM_RAM_LEN + 8)
#define BASE_ECDSAV_HASH         (BASE_ECDSAV_SIGNATURE + 2 * PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAV_POINT_A      (BASE_ECDSAV_HASH + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAV_POINT_A_X    (BASE_ECDSAV_POINT_A)
#define BASE_ECDSAV_POINT_A_Y    (BASE_ECDSAV_POINT_A_X + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAV_POINT_A_Z    (BASE_ECDSAV_POINT_A_Y + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAV_PUBLIC_KEY   (BASE_ECDSAV_POINT_A_Z + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAV_PUBLIC_KEY_X (BASE_ECDSAV_PUBLIC_KEY)
#define BASE_ECDSAV_PUBLIC_KEY_Y (BASE_ECDSAV_PUBLIC_KEY_X + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAV_PUBLIC_KEY_Z (BASE_ECDSAV_PUBLIC_KEY_Y + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAV_A            (BASE_ECDSAV_PUBLIC_KEY_Z + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAV_WORKSPACE    (BASE_ECDSAV_A + PUKCC_PARAM_RAM_LEN)

/* Driver state */
static struct {
    struct k_sem lock;
    PUKCL_PARAM pukcl_param;
    PPUKCL_PARAM p_pukcl_param;
    bool clocks_enabled;
    bool initialized;
} ecdsa_alt_state;

/* Reduce stack usage: shared buffers protected by lock */
static struct {
    uint8_t priv_key[32];
    uint8_t hash[32];
    uint8_t k[32];
    uint8_t sig_r[32];
    uint8_t sig_s[32];
} ecdsa_sign_buf;

static struct {
    uint8_t pub_x[32];
    uint8_t pub_y[32];
    uint8_t sig_r[32];
    uint8_t sig_s[32];
    uint8_t hash[32];
} ecdsa_verify_buf;

static void ecdsa_alt_init(void)
{
    if (ecdsa_alt_state.initialized) {
        return;
    }

    k_sem_init(&ecdsa_alt_state.lock, 1, 1);
    ecdsa_alt_state.clocks_enabled = false;
    ecdsa_alt_state.p_pukcl_param = &ecdsa_alt_state.pukcl_param;
    ecdsa_alt_state.initialized = true;
}

static int ecdsa_alt_enable_clocks(void)
{
    if (ecdsa_alt_state.clocks_enabled) {
        return 0;
    }

    MCLK_AHBMASK_REG |= MCLK_AHBMASK_PUKCC_Msk;

    if (!(MCLK_AHBMASK_REG & MCLK_AHBMASK_PUKCC_Msk)) {
        LOG_ERR("Failed to enable PUKCC clock");
        return -1;
    }

    ecdsa_alt_state.clocks_enabled = true;
    return 0;
}

static void memcopy_reverse(uint8_t *dest, const uint8_t *src, uint16_t len)
{
    for (uint16_t i = 0; i < len; i++) {
        dest[i] = src[len - i - 1];
    }
    memset(dest + len, 0, PUKCC_PADDING);
}

static bool ecdsa_scalar_is_valid(const uint8_t *k)
{
    bool all_zero = true;

    for (size_t i = 0; i < PUKCC_ECC_PARAM_LEN; i++) {
        if (k[i] != 0) {
            all_zero = false;
            break;
        }
    }

    if (all_zero) {
        return false;
    }

    /* k must be < n */
    if (memcmp(k, curve_p256_n, PUKCC_ECC_PARAM_LEN) >= 0) {
        return false;
    }

    return true;
}

static int pukcc_self_test(void)
{
    int timeout = 1000;

    memset(&ecdsa_alt_state.pukcl_param, 0, sizeof(PUKCL_PARAM));
    ecdsa_alt_state.p_pukcl_param = &ecdsa_alt_state.pukcl_param;

    vPUKCL_Process(SelfTest, ecdsa_alt_state.p_pukcl_param);

    while (ecdsa_alt_state.p_pukcl_param->PUKCL_Header.u2Status != PUKCL_OK && timeout > 0) {
        k_busy_wait(10);
        timeout--;
    }

    if (timeout <= 0) {
        return -1;
    }

    if (ecdsa_alt_state.p_pukcl_param->P.PUKCL_SelfTest.u4Version != PUKCL_VERSION) {
        return -1;
    }

    if (ecdsa_alt_state.p_pukcl_param->P.PUKCL_SelfTest.u4CheckNum1 != 0x6E70DDD2 ||
        ecdsa_alt_state.p_pukcl_param->P.PUKCL_SelfTest.u4CheckNum2 != 0x25C8D64F) {
        return -1;
    }

    return 0;
}

/* Check if curve is P-256 */
static bool is_p256_curve(const mbedtls_ecp_group *grp)
{
    return (grp->id == MBEDTLS_ECP_DP_SECP256R1);
}

/* Export MPI to big-endian byte array */
static int mpi_to_bytes(const mbedtls_mpi *X, uint8_t *buf, size_t len)
{
    size_t actual_len = mbedtls_mpi_size(X);
    if (actual_len > len) {
        return MBEDTLS_ERR_MPI_BUFFER_TOO_SMALL;
    }
    
    memset(buf, 0, len);
    return mbedtls_mpi_write_binary(X, buf + (len - actual_len), actual_len);
}

/* Import big-endian byte array to MPI */
static int bytes_to_mpi(mbedtls_mpi *X, const uint8_t *buf, size_t len)
{
    return mbedtls_mpi_read_binary(X, buf, len);
}

#if defined(MBEDTLS_ECDSA_SIGN_ALT)
/*
 * ECDSA sign using PUKCC hardware
 *
 * This function replaces mbedtls_ecdsa_sign() when MBEDTLS_ECDSA_SIGN_ALT is defined.
 */
int mbedtls_ecdsa_sign(mbedtls_ecp_group *grp, mbedtls_mpi *r, mbedtls_mpi *s,
                       const mbedtls_mpi *d, const unsigned char *buf, size_t blen,
                       int (*f_rng)(void *, unsigned char *, size_t), void *p_rng)
{
    int ret = 0;
    uint16_t status;
    uint8_t *priv_key = ecdsa_sign_buf.priv_key;
    uint8_t *hash = ecdsa_sign_buf.hash;
    uint8_t *k = ecdsa_sign_buf.k;
    uint8_t *sig_r = ecdsa_sign_buf.sig_r;
    uint8_t *sig_s = ecdsa_sign_buf.sig_s;

    /* Only support P-256 */
    if (!is_p256_curve(grp)) {
        return MBEDTLS_ERR_ECP_FEATURE_UNAVAILABLE;
    }

    /* Hash must be 32 bytes for P-256 */
    if (blen != 32) {
        return MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
    }

    ecdsa_alt_init();

    LOG_DBG("PUKCC HW (ALT): ECDSA P-256 sign");

    k_sem_take(&ecdsa_alt_state.lock, K_FOREVER);

    if (ecdsa_alt_enable_clocks() != 0) {
        k_sem_give(&ecdsa_alt_state.lock);
        return MBEDTLS_ERR_ECP_HW_ACCEL_FAILED;
    }

    if (pukcc_self_test() != 0) {
        k_sem_give(&ecdsa_alt_state.lock);
        return MBEDTLS_ERR_ECP_HW_ACCEL_FAILED;
    }

    /* Export private key to bytes */
    ret = mpi_to_bytes(d, priv_key, 32);
    if (ret != 0) {
        k_sem_give(&ecdsa_alt_state.lock);
        return ret;
    }

    /* Copy hash */
    memcpy(hash, buf, 32);

    /* Generate random scalar k */
    for (int attempt = 0; attempt < 10; attempt++) {
        ret = f_rng(p_rng, k, 32);
        if (ret != 0) {
            k_sem_give(&ecdsa_alt_state.lock);
            return MBEDTLS_ERR_ECP_RANDOM_FAILED;
        }
        if (ecdsa_scalar_is_valid(k)) {
            break;
        }
        if (attempt == 9) {
            k_sem_give(&ecdsa_alt_state.lock);
            return MBEDTLS_ERR_ECP_RANDOM_FAILED;
        }
    }

    /* Setup crypto RAM for ECDSA generate */
    memcopy_reverse((uint8_t *)BASE_ECDSAG_MODULO, curve_p256_p, PUKCC_ECC_PARAM_LEN);
    memcopy_reverse((uint8_t *)BASE_ECDSAG_POINT_A_X, curve_p256_gx, PUKCC_ECC_PARAM_LEN);
    memcopy_reverse((uint8_t *)BASE_ECDSAG_POINT_A_Y, curve_p256_gy, PUKCC_ECC_PARAM_LEN);
    memcopy_reverse((uint8_t *)BASE_ECDSAG_POINT_A_Z, curve_p256_one, PUKCC_ECC_PARAM_LEN);
    memcopy_reverse((uint8_t *)BASE_ECDSAG_A, curve_p256_a, PUKCC_ECC_PARAM_LEN);
    memcopy_reverse((uint8_t *)BASE_ECDSAG_ORDER, curve_p256_n, PUKCC_ECC_PARAM_LEN);
    memcopy_reverse((uint8_t *)BASE_ECDSAG_PRIVATE_KEY, priv_key, PUKCC_ECC_PARAM_LEN);
    memcopy_reverse((uint8_t *)BASE_ECDSAG_SCALAR, k, PUKCC_ECC_PARAM_LEN);
    memcopy_reverse((uint8_t *)BASE_ECDSAG_HASH, hash, PUKCC_ECC_PARAM_LEN);

    /* Clear sensitive data from stack */
    memset(k, 0, 32);
    memset(priv_key, 0, 32);

    /* Setup PUKCL parameters */
    memset(&ecdsa_alt_state.pukcl_param, 0, sizeof(PUKCL_PARAM));
    ecdsa_alt_state.p_pukcl_param = &ecdsa_alt_state.pukcl_param;

    PPUKCL_PARAM p = ecdsa_alt_state.p_pukcl_param;
    p->P.PUKCL_ZpEcDsaGenerate.nu1ModBase = (nu1)BASE_ECDSAG_MODULO;
    p->P.PUKCL_ZpEcDsaGenerate.nu1CnsBase = (nu1)BASE_ECDSAG_CNS;
    p->P.PUKCL_ZpEcDsaGenerate.nu1PointABase = (nu1)BASE_ECDSAG_POINT_A;
    p->P.PUKCL_ZpEcDsaGenerate.nu1PrivateKey = (nu1)BASE_ECDSAG_PRIVATE_KEY;
    p->P.PUKCL_ZpEcDsaGenerate.nu1ScalarNumber = (nu1)BASE_ECDSAG_SCALAR;
    p->P.PUKCL_ZpEcDsaGenerate.nu1OrderPointBase = (nu1)BASE_ECDSAG_ORDER;
    p->P.PUKCL_ZpEcDsaGenerate.nu1ABase = (nu1)BASE_ECDSAG_A;
    p->P.PUKCL_ZpEcDsaGenerate.nu1Workspace = (nu1)BASE_ECDSAG_WORKSPACE;
    p->P.PUKCL_ZpEcDsaGenerate.nu1HashBase = (nu1)BASE_ECDSAG_HASH;
    p->P.PUKCL_ZpEcDsaGenerate.u2ModLength = PUKCC_ECC_PARAM_LEN;
    p->P.PUKCL_ZpEcDsaGenerate.u2ScalarLength = PUKCC_ECC_PARAM_LEN;

    /* Execute ECDSA signature generation */
    vPUKCL_Process(ZpEcDsaGenerateFast, ecdsa_alt_state.p_pukcl_param);

    status = ecdsa_alt_state.p_pukcl_param->PUKCL_Header.u2Status;

    if (status != PUKCL_OK) {
        LOG_ERR("ECDSA sign failed: 0x%04x", status);
        k_sem_give(&ecdsa_alt_state.lock);
        return MBEDTLS_ERR_ECP_HW_ACCEL_FAILED;
    }

    /*
     * Extract signature (R || S) from crypto RAM.
     * Per Microchip docs, result is stored at Point A base:
     * R at X coordinate, S at Y coordinate.
     */
    memcopy_reverse(sig_r, (uint8_t *)BASE_ECDSAG_POINT_A_X, PUKCC_ECC_PARAM_LEN);
    memcopy_reverse(sig_s, (uint8_t *)BASE_ECDSAG_POINT_A_Y, PUKCC_ECC_PARAM_LEN);

    k_sem_give(&ecdsa_alt_state.lock);

    /* Import signature components as MPIs */
    ret = bytes_to_mpi(r, sig_r, 32);
    if (ret != 0) {
        return ret;
    }

    ret = bytes_to_mpi(s, sig_s, 32);
    if (ret != 0) {
        return ret;
    }

    return 0;
}
#endif /* MBEDTLS_ECDSA_SIGN_ALT */

#if defined(MBEDTLS_ECDSA_VERIFY_ALT)
/*
 * ECDSA verify using PUKCC hardware
 *
 * This function replaces mbedtls_ecdsa_verify() when MBEDTLS_ECDSA_VERIFY_ALT is defined.
 */
int mbedtls_ecdsa_verify(mbedtls_ecp_group *grp,
                         const unsigned char *buf, size_t blen,
                         const mbedtls_ecp_point *Q,
                         const mbedtls_mpi *r, const mbedtls_mpi *s)
{
    int ret = 0;
    uint16_t status;
    uint8_t *pub_x = ecdsa_verify_buf.pub_x;
    uint8_t *pub_y = ecdsa_verify_buf.pub_y;
    uint8_t *sig_r = ecdsa_verify_buf.sig_r;
    uint8_t *sig_s = ecdsa_verify_buf.sig_s;
    uint8_t *hash = ecdsa_verify_buf.hash;

    /* Only support P-256 */
    if (!is_p256_curve(grp)) {
        return MBEDTLS_ERR_ECP_FEATURE_UNAVAILABLE;
    }

    /* Hash must be 32 bytes for P-256 */
    if (blen != 32) {
        return MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
    }

    ecdsa_alt_init();

    LOG_DBG("PUKCC HW (ALT): ECDSA P-256 verify");

    k_sem_take(&ecdsa_alt_state.lock, K_FOREVER);

    if (ecdsa_alt_enable_clocks() != 0) {
        k_sem_give(&ecdsa_alt_state.lock);
        return MBEDTLS_ERR_ECP_HW_ACCEL_FAILED;
    }

    if (pukcc_self_test() != 0) {
        k_sem_give(&ecdsa_alt_state.lock);
        return MBEDTLS_ERR_ECP_HW_ACCEL_FAILED;
    }

    /* Export public key coordinates */
    ret = mpi_to_bytes(&Q->X, pub_x, 32);
    if (ret != 0) {
        k_sem_give(&ecdsa_alt_state.lock);
        return ret;
    }

    ret = mpi_to_bytes(&Q->Y, pub_y, 32);
    if (ret != 0) {
        k_sem_give(&ecdsa_alt_state.lock);
        return ret;
    }

    /* Export signature components */
    ret = mpi_to_bytes(r, sig_r, 32);
    if (ret != 0) {
        k_sem_give(&ecdsa_alt_state.lock);
        return ret;
    }

    ret = mpi_to_bytes(s, sig_s, 32);
    if (ret != 0) {
        k_sem_give(&ecdsa_alt_state.lock);
        return ret;
    }

    /* Copy hash */
    memcpy(hash, buf, 32);

    /* Setup crypto RAM for ECDSA verify */
    memcopy_reverse((uint8_t *)BASE_ECDSAV_MODULO, curve_p256_p, PUKCC_ECC_PARAM_LEN);
    memcopy_reverse((uint8_t *)BASE_ECDSAV_POINT_A_X, curve_p256_gx, PUKCC_ECC_PARAM_LEN);
    memcopy_reverse((uint8_t *)BASE_ECDSAV_POINT_A_Y, curve_p256_gy, PUKCC_ECC_PARAM_LEN);
    memcopy_reverse((uint8_t *)BASE_ECDSAV_POINT_A_Z, curve_p256_one, PUKCC_ECC_PARAM_LEN);
    memcopy_reverse((uint8_t *)BASE_ECDSAV_A, curve_p256_a, PUKCC_ECC_PARAM_LEN);
    memcopy_reverse((uint8_t *)BASE_ECDSAV_ORDER, curve_p256_n, PUKCC_ECC_PARAM_LEN);

    /* Signature (R || S) */
    memcopy_reverse((uint8_t *)BASE_ECDSAV_SIGNATURE, sig_r, PUKCC_ECC_PARAM_LEN);
    memcopy_reverse((uint8_t *)(BASE_ECDSAV_SIGNATURE + PUKCC_PARAM_RAM_LEN), sig_s, PUKCC_ECC_PARAM_LEN);

    /* Public key (X || Y) */
    memcopy_reverse((uint8_t *)BASE_ECDSAV_PUBLIC_KEY_X, pub_x, PUKCC_ECC_PARAM_LEN);
    memcopy_reverse((uint8_t *)BASE_ECDSAV_PUBLIC_KEY_Y, pub_y, PUKCC_ECC_PARAM_LEN);
    memcopy_reverse((uint8_t *)BASE_ECDSAV_PUBLIC_KEY_Z, curve_p256_one, PUKCC_ECC_PARAM_LEN);

    /* Hash */
    memcopy_reverse((uint8_t *)BASE_ECDSAV_HASH, hash, PUKCC_ECC_PARAM_LEN);

    /* Setup PUKCL parameters */
    memset(&ecdsa_alt_state.pukcl_param, 0, sizeof(PUKCL_PARAM));
    ecdsa_alt_state.p_pukcl_param = &ecdsa_alt_state.pukcl_param;

    PPUKCL_PARAM p = ecdsa_alt_state.p_pukcl_param;
    p->P.PUKCL_ZpEcDsaVerify.nu1ModBase = (nu1)BASE_ECDSAV_MODULO;
    p->P.PUKCL_ZpEcDsaVerify.nu1CnsBase = (nu1)BASE_ECDSAV_CNS;
    p->P.PUKCL_ZpEcDsaVerify.nu1PointABase = (nu1)BASE_ECDSAV_POINT_A;
    p->P.PUKCL_ZpEcDsaVerify.nu1PointPublicKeyGen = (nu1)BASE_ECDSAV_PUBLIC_KEY;
    p->P.PUKCL_ZpEcDsaVerify.nu1PointSignature = (nu1)BASE_ECDSAV_SIGNATURE;
    p->P.PUKCL_ZpEcDsaVerify.nu1OrderPointBase = (nu1)BASE_ECDSAV_ORDER;
    p->P.PUKCL_ZpEcDsaVerify.nu1ABase = (nu1)BASE_ECDSAV_A;
    p->P.PUKCL_ZpEcDsaVerify.nu1Workspace = (nu1)BASE_ECDSAV_WORKSPACE;
    p->P.PUKCL_ZpEcDsaVerify.nu1HashBase = (nu1)BASE_ECDSAV_HASH;
    p->P.PUKCL_ZpEcDsaVerify.u2ModLength = PUKCC_ECC_PARAM_LEN;
    p->P.PUKCL_ZpEcDsaVerify.u2ScalarLength = PUKCC_ECC_PARAM_LEN;

    /* Execute verification */
    vPUKCL_Process(ZpEcDsaVerifyFast, ecdsa_alt_state.p_pukcl_param);

    status = ecdsa_alt_state.p_pukcl_param->PUKCL_Header.u2Status;

    k_sem_give(&ecdsa_alt_state.lock);

    if (status == PUKCL_OK) {
        return 0;
    } else if (status == 0x8002) {  /* PUKCL_WRONG_SIGNATURE */
        return MBEDTLS_ERR_ECP_VERIFY_FAILED;
    } else {
        LOG_ERR("ECDSA verify failed: 0x%04x", status);
        return MBEDTLS_ERR_ECP_HW_ACCEL_FAILED;
    }
}
#endif /* MBEDTLS_ECDSA_VERIFY_ALT */

#endif /* MBEDTLS_ECDSA_SIGN_ALT || MBEDTLS_ECDSA_VERIFY_ALT */
