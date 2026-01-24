# Copyright (c) 2025 Microchip Technology Inc.
# SPDX-License-Identifier: Apache-2.0

# Security module headers for ICM and PUKCC

zephyr_include_directories_ifdef(CONFIG_CRYPTO_MCHP_ICM .)
zephyr_include_directories_ifdef(CONFIG_CRYPTO_MCHP_PUKCC .)
