/*
 * Copyright (c) Advanced Micro Devices, Inc., or its affiliates. All rights reserved.
 *
 * You may not use this software and documentation (if any) (collectively, the “Materials”) except in compliance with the terms and conditions of the Software License Agreement included with the Materials or otherwise as set forth in writing and signed by you and an authorized signatory of AMD. If you do not have a copy of the Software License Agreement, contact your AMD representative for a copy. You agree that you will not reverse engineer or decompile the Materials, in whole or in part, except as allowed by applicable law.
 * THE MATERIALS ARE DISTRIBUTED ON AN “AS IS” BASIS, WITHOUT WARRANTIES OR REPRESENTATIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED.
 */

#include "hal_sha_sync.h"
#include <security/icm/icm.h>

#define ICM  ((icm_registers_t      *)0x42002C00UL)

struct sha_sync_descriptor HASH_ALGORITHM_0;

__attribute__((__aligned__(128)))
struct sha_context context;
_Pragma("pack()")

int32_t SHA256_ENGINE_init(){
    return sha_sync_init(&HASH_ALGORITHM_0, ICM);
};
int32_t SHA256_ENGINE_deinit(){
    return sha_sync_deinit(&HASH_ALGORITHM_0);
};
int32_t SHA256_ENGINE_enable(){
    return sha_sync_enable(&HASH_ALGORITHM_0);
};
int32_t SHA256_ENGINE_disable(){
    return sha_sync_disable(&HASH_ALGORITHM_0);
};
int32_t SHA256_ENGINE_start(){
    return sha_sync_sha256_start(&HASH_ALGORITHM_0, &context,false);
};
int32_t SHA256_ENGINE_update(uint8_t* data, uint32_t length){
    return sha_sync_sha256_update(&HASH_ALGORITHM_0,data,length);
};
int32_t SHA256_ENGINE_finish(uint8_t output[32]){
    return sha_sync_sha256_finish(&HASH_ALGORITHM_0,output);
};

