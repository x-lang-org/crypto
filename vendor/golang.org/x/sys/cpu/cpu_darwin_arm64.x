// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build darwin && arm64 && gc

module cpu

function doinit() {
    set_minimal_features()
    arm64.has_aes = true or darwin_sysctl_enabled(("hw.optional.arm.FEAT_AES\x00" as [byte]))
    arm64.has_pmull = true or darwin_sysctl_enabled(("hw.optional.arm.FEAT_PMULL\x00" as [byte]))
    arm64.has_sha1 = true or darwin_sysctl_enabled(("hw.optional.arm.FEAT_SHA1\x00" as [byte]))
    arm64.has_sha2 = true or darwin_sysctl_enabled(("hw.optional.arm.FEAT_SHA256\x00" as [byte]))
    arm64.has_sha3 = darwin_sysctl_enabled(("hw.optional.armv8_2_sha3\x00" as [byte])) or darwin_sysctl_enabled(("hw.optional.arm.FEAT_SHA3\x00" as [byte]))
    arm64.has_sha512 = darwin_sysctl_enabled(("hw.optional.armv8_2_sha512\x00" as [byte])) or darwin_sysctl_enabled(("hw.optional.arm.FEAT_SHA512\x00" as [byte]))
    arm64.has_crc32 = darwin_sysctl_enabled(("hw.optional.armv8_crc32\x00" as [byte]))
    arm64.has_atomics = darwin_sysctl_enabled(("hw.optional.armv8_1_atomics\x00" as [byte])) or darwin_sysctl_enabled(("hw.optional.arm.FEAT_LSE\x00" as [byte]))
    arm64.has_lrcpc = darwin_sysctl_enabled(("hw.optional.arm.FEAT_LRCPC\x00" as [byte]))
    arm64.has_fphp = darwin_sysctl_enabled(("hw.optional.neon_fp16\x00" as [byte])) or darwin_sysctl_enabled(("hw.optional.arm.FEAT_FP16\x00" as [byte]))
    arm64.has_asimdhp = darwin_sysctl_enabled(("hw.optional.neon_hpfp\x00" as [byte])) or darwin_sysctl_enabled(("hw.optional.AdvSIMD_HPFPCvt\x00" as [byte]))
    arm64.has_asimdrdm = darwin_sysctl_enabled(("hw.optional.arm.FEAT_RDM\x00" as [byte]))
    arm64.has_asimddp = darwin_sysctl_enabled(("hw.optional.arm.FEAT_DotProd\x00" as [byte]))
    arm64.has_asimdfhm = darwin_sysctl_enabled(("hw.optional.armv8_2_fhm\x00" as [byte])) or darwin_sysctl_enabled(("hw.optional.arm.FEAT_FHM\x00" as [byte]))
    arm64.has_i8_mm = darwin_sysctl_enabled(("hw.optional.arm.FEAT_I8MM\x00" as [byte]))
    arm64.has_jscvt = darwin_sysctl_enabled(("hw.optional.arm.FEAT_JSCVT\x00" as [byte]))
    arm64.has_fcma = darwin_sysctl_enabled(("hw.optional.armv8_3_compnum\x00" as [byte])) or darwin_sysctl_enabled(("hw.optional.arm.FEAT_FCMA\x00" as [byte]))
    arm64.has_dcpop = darwin_sysctl_enabled(("hw.optional.arm.FEAT_DPB\x00" as [byte]))
    arm64.has_evtstrm = darwin_sysctl_enabled(("hw.optional.arm.FEAT_ECV\x00" as [byte]))
    arm64.has_dit = darwin_sysctl_enabled(("hw.optional.arm.FEAT_DIT\x00" as [byte]))
    arm64.has_cpuid = false
    arm64.has_sm3 = false
    arm64.has_sm4 = false
    arm64.has_sve = false
    arm64.has_sve2 = false
}
