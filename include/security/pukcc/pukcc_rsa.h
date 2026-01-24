/*
 * Copyright (c) 2025 Microchip Technology Inc. and its subsidiaries.
 * SPDX-License-Identifier: Apache-2.0
 *
 * PUKCC RSA API Header
 *
 * Provides RSA operations using the PUKCC hardware accelerator.
 * This is the public API - applications should use these functions
 * rather than directly accessing the PUKCC hardware.
 */

#ifndef PUKCC_RSA_H
#define PUKCC_RSA_H

#include <stdint.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

/* RSA Key Sizes (in bytes) */
#define RSA_MODULO_LENGTH_4096  512u
#define RSA_MODULO_LENGTH_2048  256u
#define RSA_MODULO_LENGTH_1024  128u

/**
 * @brief Initialize PUKCC hardware for RSA operations
 *
 * @return 0 on success, negative error code on failure
 */
int pukcc_rsa_init(void);

/**
 * @brief Verify RSA PKCS#1 v1.5 signature (extract hash from signature)
 *
 * This function performs RSA public key operation to decrypt the signature
 * and extract the hash value from the PKCS#1 v1.5 padded result.
 *
 * @param rsa_modulo   RSA public modulus (N)
 * @param modulo_len   Length of modulus in bytes
 * @param signature    Encrypted signature
 * @param return_hash  Buffer to store extracted hash (32 bytes for SHA-256)
 *
 * @return true on success, false on failure
 */
bool pukcc_rsa_verify(const uint8_t *rsa_modulo,
                      uint32_t modulo_len,
                      const uint8_t *signature,
                      uint8_t *return_hash);

/**
 * @brief Perform RSA public key operation (exponentiation)
 *
 * Computes: result = base^exponent mod modulo
 *
 * @param modulo       RSA modulus
 * @param modulo_len   Modulus length in bytes
 * @param base         Base value (input data)
 * @param exponent     Public exponent (typically 65537 = 0x010001)
 * @param exp_len      Exponent length in bytes
 * @param result       Output buffer for result
 *
 * @return 0 on success, PUKCL status code on failure
 */
int pukcc_rsa_exp_mod(const uint8_t *modulo,
                      uint32_t modulo_len,
                      const uint8_t *base,
                      const uint8_t *exponent,
                      uint32_t exp_len,
                      uint8_t *result);

#ifdef __cplusplus
}
#endif

#endif /* PUKCC_RSA_H */
