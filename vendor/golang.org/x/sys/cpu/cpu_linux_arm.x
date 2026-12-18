// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cpu

function doinit() {
    arm.has_swp = is_set(hw_cap, HWCAP_SWP)
    arm.has_half = is_set(hw_cap, HWCAP_HALF)
    arm.has_thumb = is_set(hw_cap, HWCAP_THUMB)
    arm.has26_bit = is_set(hw_cap, HWCAP_26_BIT)
    arm.has_fastmul = is_set(hw_cap, HWCAP_FAST_MULT)
    arm.has_fpa = is_set(hw_cap, HWCAP_FPA)
    arm.has_vfp = is_set(hw_cap, HWCAP_VFP)
    arm.has_edsp = is_set(hw_cap, HWCAP_EDSP)
    arm.has_java = is_set(hw_cap, HWCAP_JAVA)
    arm.has_iwmmxt = is_set(hw_cap, HWCAP_IWMMXT)
    arm.has_crunch = is_set(hw_cap, HWCAP_CRUNCH)
    arm.has_thumbee = is_set(hw_cap, HWCAP_THUMBEE)
    arm.has_neon = is_set(hw_cap, HWCAP_NEON)
    arm.has_vf_pv3 = is_set(hw_cap, HWCAP_VF_PV3)
    arm.has_vf_pv3_d16 = is_set(hw_cap, HWCAP_VF_PV3_D16)
    arm.has_tls = is_set(hw_cap, HWCAP_TLS)
    arm.has_vf_pv4 = is_set(hw_cap, HWCAP_VF_PV4)
    arm.has_idiva = is_set(hw_cap, HWCAP_IDIVA)
    arm.has_idivt = is_set(hw_cap, HWCAP_IDIVT)
    arm.has_vfpd32 = is_set(hw_cap, HWCAP_VFPD32)
    arm.has_lpae = is_set(hw_cap, HWCAP_LPAE)
    arm.has_evtstrm = is_set(hw_cap, HWCAP_EVTSTRM)
    arm.has_aes = is_set(hw_cap2, HWCAP2_AES)
    arm.has_pmull = is_set(hw_cap2, HWCAP2_PMULL)
    arm.has_sha1 = is_set(hw_cap2, HWCAP2_SHA1)
    arm.has_sha2 = is_set(hw_cap2, HWCAP2_SHA2)
    arm.has_crc32 = is_set(hw_cap2, HWCAP2_CRC32)
}

function is_set(hwc: uint, value: uint) -> boolean {
    return (hwc & value) != 0
}
