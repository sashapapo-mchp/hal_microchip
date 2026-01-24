/*
 * Copyright (c) 2025-2026 Microchip Technology Inc.
 * SPDX-License-Identifier: Apache-2.0
 *
 * MbedTLS RSA ALT Implementation using PUKCC Hardware
 *
 * This header defines the custom RSA context for hardware-accelerated
 * RSA operations using the PUKCC (Public Key Cryptographic Controller).
 */

#ifndef MBEDTLS_RSA_ALT_H
#define MBEDTLS_RSA_ALT_H

#include "mbedtls/build_info.h"
#include "mbedtls/bignum.h"
#include "mbedtls/md.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief   The RSA context structure using PUKCC hardware acceleration.
 *
 * This structure mirrors the standard MbedTLS RSA context but operations
 * are performed using the PUKCC hardware accelerator.
 */
typedef struct mbedtls_rsa_context {
    int ver;                    /*!< Reserved for internal purposes. */
    size_t len;                 /*!< The size of N in bytes. */

    mbedtls_mpi N;              /*!< The public modulus. */
    mbedtls_mpi E;              /*!< The public exponent. */

    mbedtls_mpi D;              /*!< The private exponent. */
    mbedtls_mpi P;              /*!< The first prime factor. */
    mbedtls_mpi Q;              /*!< The second prime factor. */

    mbedtls_mpi DP;             /*!< D % (P - 1). */
    mbedtls_mpi DQ;             /*!< D % (Q - 1). */
    mbedtls_mpi QP;             /*!< 1 / (Q % P). */

    mbedtls_mpi RN;             /*!< cached R^2 mod N. */

    mbedtls_mpi RP;             /*!< cached R^2 mod P. */
    mbedtls_mpi RQ;             /*!< cached R^2 mod Q. */

    mbedtls_mpi Vi;             /*!< The cached blinding value. */
    mbedtls_mpi Vf;             /*!< The cached un-blinding value. */

    int padding;                /*!< Padding mode: MBEDTLS_RSA_PKCS_V15 or V21. */
    int hash_id;                /*!< Hash identifier for PSS or OAEP. */

#if defined(MBEDTLS_THREADING_C)
    mbedtls_threading_mutex_t mutex;  /*!< Thread-safety mutex. */
#endif
} mbedtls_rsa_context;

#ifdef __cplusplus
}
#endif

#endif /* MBEDTLS_RSA_ALT_H */
