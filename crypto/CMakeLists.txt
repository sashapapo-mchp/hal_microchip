# Copyright (c) 2025-2026 Microchip Technology Inc.
# SPDX-License-Identifier: Apache-2.0

# MbedTLS ALT hardware accelerator implementations for Microchip devices
#
# These files provide hardware-accelerated implementations of MbedTLS
# cryptographic functions using:
# - ICM (Integrity Check Monitor) for SHA-256 hashing
# - PUKCC (Public Key Cryptographic Controller) for ECDSA operations
#
# The source files are included by the mbedTLS module CMakeLists.txt
# when the corresponding CONFIG_MBEDTLS_*_ALT options are enabled.
