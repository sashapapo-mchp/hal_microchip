/*
 * Copyright (c) Advanced Micro Devices, Inc., or its affiliates. All rights reserved.
 *
 * You may not use this software and documentation (if any) (collectively, the “Materials”) except in compliance with the terms and conditions of the Software License Agreement included with the Materials or otherwise as set forth in writing and signed by you and an authorized signatory of AMD. If you do not have a copy of the Software License Agreement, contact your AMD representative for a copy. You agree that you will not reverse engineer or decompile the Materials, in whole or in part, except as allowed by applicable law.
 * THE MATERIALS ARE DISTRIBUTED ON AN “AS IS” BASIS, WITHOUT WARRANTIES OR REPRESENTATIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED.
 */

#ifndef ECC_H
#define ECC_H
#include "CryptoLib_typedef_pb.h"
#include "CryptoLib_mapping_pb.h"
#include "CryptoLib_cf_pb.h"
#include "CryptoLib_Headers_pb.h"
#include "CryptoLib_Hardware_pb.h"

#include <stddef.h>                     // Defines NULL
#include <stdbool.h>                    // Defines true
#include <stdlib.h>                     // Defines EXIT_FAILURE

#define PUKCC_ECC_PARAM_LEN 32u
typedef struct {
    uint8_t a[PUKCC_ECC_PARAM_LEN];
    uint8_t modulo_p[PUKCC_ECC_PARAM_LEN];
    uint8_t base_x[PUKCC_ECC_PARAM_LEN];
    uint8_t base_y[PUKCC_ECC_PARAM_LEN];
    uint8_t base_z[PUKCC_ECC_PARAM_LEN];
    uint8_t order[PUKCC_ECC_PARAM_LEN];
    uint8_t one[PUKCC_ECC_PARAM_LEN];
} PUKCC_CURVE_256_X;
__attribute__((aligned(4))) const PUKCC_CURVE_256_X curve_p256 = {
    // Elliptical curve equation:  x^3 = x^2 + a*x + b
    .a = {
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfc,
    },
    .modulo_p = {
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    },
    .base_x = {
        0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47,
        0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4, 0x40, 0xf2,
        0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0,
        0xf4, 0xa1, 0x39, 0x45, 0xd8, 0x98, 0xc2, 0x96,
    },
    .base_y = {
        0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b,
        0x8e, 0xe7, 0xeb, 0x4a, 0x7c, 0x0f, 0x9e, 0x16,
        0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce,
        0xcb, 0xb6, 0x40, 0x68, 0x37, 0xbf, 0x51, 0xf5,
    },
    .order = {
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
        0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
    },
    .one = {
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
    }

};
#define PUKCC_PADDING 4u
#define PUKCC_PARAM_RAM_LEN (PUKCC_ECC_PARAM_LEN + PUKCC_PADDING)
#define PUKCC_BASE_CRYPTO_RAM 0x02011000u

#define BASE_ECDSAV_MODULO PUKCC_BASE_CRYPTO_RAM
#define BASE_ECDSAV_CNS (BASE_ECDSAV_MODULO + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAV_ORDER (BASE_ECDSAV_CNS + PUKCC_PARAM_RAM_LEN + 8)
#define BASE_ECDSAV_SIGNATURE (BASE_ECDSAV_ORDER + PUKCC_PARAM_RAM_LEN + 8)
#define BASE_ECDSAV_HASH (BASE_ECDSAV_SIGNATURE + 2 * PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAV_POINT_A (BASE_ECDSAV_HASH + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAV_POINT_A_X (BASE_ECDSAV_POINT_A)
#define BASE_ECDSAV_POINT_A_Y (BASE_ECDSAV_POINT_A_X + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAV_POINT_A_Z (BASE_ECDSAV_POINT_A_Y + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAV_PUBLIC_KEY (BASE_ECDSAV_POINT_A_Z + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAV_PUBLIC_KEY_X (BASE_ECDSAV_PUBLIC_KEY)
#define BASE_ECDSAV_PUBLIC_KEY_Y (BASE_ECDSAV_PUBLIC_KEY_X + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAV_PUBLIC_KEY_Z (BASE_ECDSAV_PUBLIC_KEY_Y + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAV_A (BASE_ECDSAV_PUBLIC_KEY_Z + PUKCC_PARAM_RAM_LEN)
#define BASE_ECDSAV_WORKSPACE (BASE_ECDSAV_A + PUKCC_PARAM_RAM_LEN)

PPUKCL_PARAM pvPUKCLParam;
PUKCL_PARAM  PUKCLParam;

static void pukcc_memcopy(uint8_t* dest, const uint8_t* src)
{
    uint16_t cnt = 0;
    uint8_t* p_dest;
    p_dest = dest;

    while (cnt < PUKCC_ECC_PARAM_LEN) {
        *(p_dest++) = src[PUKCC_ECC_PARAM_LEN - cnt - 1];
        cnt++;
    }
    memset(p_dest, 0, PUKCC_PADDING);
};
static void pukcc_init_params_ecdsa_verification(
    const uint8_t* signature,
    const uint8_t* hash,
    const uint8_t* public_key,
    const PUKCC_CURVE_256_X curve)
{
    pukcc_memcopy((uint8_t*)(BASE_ECDSAV_MODULO), curve.modulo_p);
    pukcc_memcopy((uint8_t*)(BASE_ECDSAV_POINT_A_X), curve.base_x);
    pukcc_memcopy((uint8_t*)(BASE_ECDSAV_POINT_A_Y), curve.base_y);
    pukcc_memcopy((uint8_t*)(BASE_ECDSAV_POINT_A_Z), curve.one);
    pukcc_memcopy((uint8_t*)(BASE_ECDSAV_A), curve.a);
    pukcc_memcopy((uint8_t*)(BASE_ECDSAV_ORDER), curve.order);
    pukcc_memcopy((uint8_t*)(BASE_ECDSAV_SIGNATURE), signature);
    pukcc_memcopy((uint8_t*)(BASE_ECDSAV_SIGNATURE) + PUKCC_PARAM_RAM_LEN, signature + PUKCC_ECC_PARAM_LEN);
    pukcc_memcopy((uint8_t*)(BASE_ECDSAV_PUBLIC_KEY_X), public_key);
    pukcc_memcopy((uint8_t*)(BASE_ECDSAV_PUBLIC_KEY_Y), public_key + PUKCC_ECC_PARAM_LEN);
    pukcc_memcopy((uint8_t*)(BASE_ECDSAV_PUBLIC_KEY_Z), curve.one);
    pukcc_memcopy((uint8_t*)(BASE_ECDSAV_HASH), hash);
    PUKCL_ZpEcDsaVerify(nu1ModBase) = (nu1)BASE_ECDSAV_MODULO;
    PUKCL_ZpEcDsaVerify(nu1CnsBase) = (nu1)BASE_ECDSAV_CNS;
    PUKCL_ZpEcDsaVerify(nu1PointABase) = (nu1)BASE_ECDSAV_POINT_A;
    PUKCL_ZpEcDsaVerify(nu1PointPublicKeyGen) = (nu1)BASE_ECDSAV_PUBLIC_KEY;
    PUKCL_ZpEcDsaVerify(nu1PointSignature) = (nu1)BASE_ECDSAV_SIGNATURE;
    PUKCL_ZpEcDsaVerify(nu1OrderPointBase) = (nu1)BASE_ECDSAV_ORDER;
    PUKCL_ZpEcDsaVerify(nu1ABase) = (nu1)BASE_ECDSAV_A;
    PUKCL_ZpEcDsaVerify(nu1Workspace) = (nu1)BASE_ECDSAV_WORKSPACE;
    PUKCL_ZpEcDsaVerify(nu1HashBase) = (nu1)BASE_ECDSAV_HASH;
    PUKCL_ZpEcDsaVerify(u2ModLength) = PUKCC_ECC_PARAM_LEN;
    PUKCL_ZpEcDsaVerify(u2ScalarLength) = PUKCC_ECC_PARAM_LEN;
};

uint8_t pukcc_ecdsa_verify(
    const uint8_t* public_key,
    const uint8_t* signature,
    const uint8_t* hash
    )
{
    memset(&PUKCLParam, 0, sizeof(PUKCL_PARAM));

	pvPUKCLParam = &PUKCLParam;
	vPUKCL_Process(SelfTest, pvPUKCLParam);

	while (PUKCL(u2Status) != PUKCL_OK)
		;

	while (pvPUKCLParam->P.PUKCL_SelfTest.u4Version != PUKCL_VERSION)
		;

	while (pvPUKCLParam->P.PUKCL_SelfTest.u4CheckNum1 != 0x6E70DDD2)
		;

	while (pvPUKCLParam->P.PUKCL_SelfTest.u4CheckNum2 != 0x25C8D64F)
		;
    pukcc_init_params_ecdsa_verification(signature, hash, public_key, curve_p256);
    vPUKCL_Process(ZpEcDsaVerifyFast, pvPUKCLParam);
    return PUKCL(u2Status);
};

#endif