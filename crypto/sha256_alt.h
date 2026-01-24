/*
 * Copyright (c) 2025-2026 Microchip Technology Inc.
 * SPDX-License-Identifier: Apache-2.0
 *
 * MbedTLS SHA-256 ALT Implementation using ICM Hardware
 *
 * This header provides the alternative context structure for mbedtls_sha256
 * when MBEDTLS_SHA256_ALT is defined.
 */

#ifndef MBEDTLS_SHA256_ALT_H
#define MBEDTLS_SHA256_ALT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * \brief          SHA-256 context structure (hardware accelerated)
 *
 * This context is used by the ICM hardware accelerator to compute
 * SHA-256 hashes. It buffers data until a complete block is available.
 */
typedef struct mbedtls_sha256_context {
    uint8_t buffer[128];    /**< Data buffer for multi-part hashing */
    size_t buffer_len;      /**< Current length of buffered data */
    size_t total_len;       /**< Total length of data processed */
    int is224;              /**< 0 for SHA-256, 1 for SHA-224 */
    int initialized;        /**< Context has been initialized */
} mbedtls_sha256_context;

#ifdef __cplusplus
}
#endif

#endif /* MBEDTLS_SHA256_ALT_H */
