/*
 * Copyright (c) Advanced Micro Devices, Inc., or its affiliates. All rights reserved.
 *
 * You may not use this software and documentation (if any) (collectively, the “Materials”) except in compliance with the terms and conditions of the Software License Agreement included with the Materials or otherwise as set forth in writing and signed by you and an authorized signatory of AMD. If you do not have a copy of the Software License Agreement, contact your AMD representative for a copy. You agree that you will not reverse engineer or decompile the Materials, in whole or in part, except as allowed by applicable law.
 * THE MATERIALS ARE DISTRIBUTED ON AN “AS IS” BASIS, WITHOUT WARRANTIES OR REPRESENTATIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED.
 */

#ifndef RSA_H
#define RSA_H
#include "CryptoLib_typedef_pb.h"
#include "CryptoLib_mapping_pb.h"
#include "CryptoLib_cf_pb.h"
#include "CryptoLib_Headers_pb.h"
#include "CryptoLib_Hardware_pb.h"

#include <stddef.h>                     // Defines NULL
#include <stdbool.h>                    // Defines true
#include <stdlib.h>                     // Defines EXIT_FAILURE


#define RSA_MODULO_LENGTH 512u

#define BASE_REDMOD_MODULO AT91C_BASE_CRYPTO_RAM
#define BASE_REDMOD_CNSBASE (BASE_REDMOD_MODULO + RSA_MODULO_LENGTH + 4)
#define BASE_REDMOD_RBASE (BASE_REDMOD_CNSBASE + RSA_MODULO_LENGTH + 12)
#define BASE_REDMOD_XBASE (BASE_REDMOD_RBASE + 64)

#define BASE_RSA_MODULO AT91C_BASE_CRYPTO_RAM
#define BASE_RSA_CNSBASE (BASE_RSA_MODULO + RSA_MODULO_LENGTH + 4)
#define BASE_RSA_XBASE (BASE_RSA_CNSBASE + RSA_MODULO_LENGTH + 12)
#define BASE_RSA_PRECOMPBASE (BASE_RSA_XBASE + RSA_MODULO_LENGTH + 16)
#define BASE_RSA_EXPBASE (BASE_RSA_PRECOMPBASE + 3*(RSA_MODULO_LENGTH+4) + 8)

PPUKCL_PARAM pvPUKCLParam;
PUKCL_PARAM  PUKCLParam;

static void pukcc_memcopy(uint8_t* p_dest, const uint8_t* src,uint16_t size,uint16_t padding)
{

    memcpy(p_dest,src,size);

    memset(p_dest+size, 0, padding);
};
uint8_t exponent[] = {0x00,0x00,0x00,0x00,0x01,0x00,0x01,0x00};

bool rsa_verify(uint8_t* rsa_modulo, uint8_t* sign, uint8_t* return_hash){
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


    pukcc_memcopy((uint8_t*)(BASE_REDMOD_MODULO), rsa_modulo,RSA_MODULO_LENGTH,4);
    memset((void*)BASE_REDMOD_CNSBASE, 0, RSA_MODULO_LENGTH + 12);
    memset((void*)BASE_REDMOD_RBASE, 0, 64);
    memset((void*)BASE_REDMOD_XBASE, 0, (RSA_MODULO_LENGTH * 2) + 8);
    memset(&PUKCLParam, 0, sizeof(PUKCL_PARAM));


    PUKCL(u2Option) = PUKCL_REDMOD_SETUP;
    PUKCL(Specific).CarryIn = 0;
    PUKCL(Specific).Gf2n = 0;
    PUKCL_RedMod(u2ModLength) = RSA_MODULO_LENGTH;
    PUKCL_RedMod(nu1ModBase) = (nu1)(BASE_REDMOD_MODULO);
    PUKCL_RedMod(nu1CnsBase) = (nu1)(BASE_REDMOD_CNSBASE);
    PUKCL_RedMod(nu1RBase) = (nu1)(BASE_REDMOD_RBASE);
    PUKCL_RedMod(nu1XBase) = (nu1)(BASE_REDMOD_XBASE);

    vPUKCL_Process(RedMod, pvPUKCLParam);

    uint32_t ret = PUKCL(u2Status);

    if (ret != PUKCL_OK)
    {

        return false;
    }

    memset(&PUKCLParam, 0, sizeof(PUKCL_PARAM));
    pukcc_memcopy((uint8_t*)(BASE_RSA_XBASE), sign,RSA_MODULO_LENGTH,16);
    memset((uint8_t*)BASE_RSA_PRECOMPBASE,0, 3*(RSA_MODULO_LENGTH+4) + 8);
    pukcc_memcopy((uint8_t*)(BASE_RSA_EXPBASE), exponent,8,0);
    PUKCL(u2Option) = PUKCL_EXPMOD_FASTRSA | PUKCL_EXPMOD_WINDOWSIZE_1 | PUKCL_EXPMOD_EXPINPUKCCRAM;

    PUKCL_ExpMod(nu1ModBase) = (nu1)BASE_RSA_MODULO;
    PUKCL_ExpMod(u2ModLength) = RSA_MODULO_LENGTH;
    PUKCL_ExpMod(nu1CnsBase) = (nu1)BASE_RSA_CNSBASE;
    PUKCL_ExpMod(nu1XBase) = (nu1)BASE_RSA_XBASE;
    PUKCL_ExpMod(nu1PrecompBase) = (nu1)BASE_RSA_PRECOMPBASE;
    PUKCL_ExpMod(pfu1ExpBase) = (pfu1)BASE_RSA_EXPBASE;
    PUKCL_ExpMod(u2ExpLength) = 4;
    PUKCL_ExpMod(u1Blinding)  = 0x00;
    vPUKCL_Process(ExpMod, pvPUKCLParam);
    ret = PUKCL(u2Status);

    if (ret != PUKCL_OK)
        return false;


    for(int i=0;i<32;i++){
        return_hash[31-i] = *(uint8_t*)(BASE_RSA_XBASE+i);
    }

    return true;

};

#endif