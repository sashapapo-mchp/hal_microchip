/*
 * Copyright (c) Advanced Micro Devices, Inc., or its affiliates. All rights reserved.
 *
 * You may not use this software and documentation (if any) (collectively, the “Materials”) except in compliance with the terms and conditions of the Software License Agreement included with the Materials or otherwise as set forth in writing and signed by you and an authorized signatory of AMD. If you do not have a copy of the Software License Agreement, contact your AMD representative for a copy. You agree that you will not reverse engineer or decompile the Materials, in whole or in part, except as allowed by applicable law.
 * THE MATERIALS ARE DISTRIBUTED ON AN “AS IS” BASIS, WITHOUT WARRANTIES OR REPRESENTATIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED.
 */

#ifndef ICM_H
#define ICM_H
#include <stdint.h>

int32_t SHA256_ENGINE_init();
int32_t SHA256_ENGINE_deinit();
int32_t SHA256_ENGINE_enable();
int32_t SHA256_ENGINE_disable();
int32_t SHA256_ENGINE_start();
int32_t SHA256_ENGINE_update(uint8_t* data, uint32_t length);
int32_t SHA256_ENGINE_finish(uint8_t output[32]);



#endif