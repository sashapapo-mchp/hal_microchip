/*
 * Copyright (c) 2025 Microchip Technology Inc. and its subsidiaries.
 * SPDX-License-Identifier: Apache-2.0
 *
 * PUKCC ECC (Elliptic Curve Cryptography) API Header
 *
 * Provides ECDSA signature verification using the PUKCC hardware accelerator.
 * This is the public API - applications should use these functions
 * rather than directly accessing the PUKCC hardware.
 */

#ifndef PUKCC_ECC_H
#define PUKCC_ECC_H

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ECC Parameter Length for P-256 curve (in bytes) */
#define PUKCC_ECC_P256_PARAM_LEN    32u
#define PUKCC_ECC_P256_PUBKEY_LEN   64u  /* X || Y coordinates */
#define PUKCC_ECC_P256_SIG_LEN      64u  /* R || S values */
#define PUKCC_ECC_P256_HASH_LEN     32u  /* SHA-256 */

/**
 * @brief Initialize PUKCC hardware for ECC operations
 *
 * @return 0 on success, negative error code on failure
 */
int pukcc_ecc_init(void);

/**
 * @brief Verify ECDSA P-256 signature
 *
 * Verifies that the signature (R, S) over the hash was created
 * using the private key corresponding to the given public key.
 *
 * @param public_key Public key (64 bytes: X || Y coordinates, big-endian)
 * @param signature  Signature (64 bytes: R || S values, big-endian)
 * @param hash       SHA-256 hash of the message (32 bytes)
 *
 * @return 0 on successful verification, non-zero on failure:
 *         - Positive values are PUKCL status codes (0x8002 = wrong signature)
 *         - Negative values are Zephyr error codes
 */
int pukcc_ecdsa_p256_verify(const uint8_t *public_key,
                            const uint8_t *signature,
                            const uint8_t *hash);

#ifdef __cplusplus
}
#endif

#endif /* PUKCC_ECC_H */
