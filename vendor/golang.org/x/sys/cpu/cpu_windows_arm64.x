// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cpu

function doinit() {
    arm64.has_asimd = true
    arm64.has_fp = true
    if is_processor_feature_present(PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE) {
        arm64.has_aes = true
        arm64.has_pmull = true
        arm64.has_sha1 = true
        arm64.has_sha2 = true
    }
    arm64.has_sha3 = is_processor_feature_present(PF_ARM_SHA3_INSTRUCTIONS_AVAILABLE)
    arm64.has_crc32 = is_processor_feature_present(PF_ARM_V8_CRC32_INSTRUCTIONS_AVAILABLE)
    arm64.has_sha512 = is_processor_feature_present(PF_ARM_SHA512_INSTRUCTIONS_AVAILABLE)
    arm64.has_atomics = is_processor_feature_present(PF_ARM_V81_ATOMIC_INSTRUCTIONS_AVAILABLE)
    if is_processor_feature_present(PF_ARM_V82_DP_INSTRUCTIONS_AVAILABLE) {
        arm64.has_asimddp = true
        arm64.has_asimdrdm = true
    }
    if is_processor_feature_present(PF_ARM_V83_LRCPC_INSTRUCTIONS_AVAILABLE) {
        arm64.has_lrcpc = true
        arm64.has_sm3 = true
    }
    arm64.has_sve = is_processor_feature_present(PF_ARM_SVE_INSTRUCTIONS_AVAILABLE)
    arm64.has_sve2 = is_processor_feature_present(PF_ARM_SVE2_INSTRUCTIONS_AVAILABLE)
    arm64.has_jscvt = is_processor_feature_present(PF_ARM_V83_JSCVT_INSTRUCTIONS_AVAILABLE)
}
