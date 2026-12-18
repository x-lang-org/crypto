// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cpu

const CACHE_LINE_SIZE = 32

// HWCAP/HWCAP2 bits.
// These are specific to Linux.
const HWCAP_SWP = 1 << 0
const HWCAP_HALF = 1 << 1
const HWCAP_THUMB = 1 << 2
const HWCAP_26_BIT = 1 << 3
const HWCAP_FAST_MULT = 1 << 4
const HWCAP_FPA = 1 << 5
const HWCAP_VFP = 1 << 6
const HWCAP_EDSP = 1 << 7
const HWCAP_JAVA = 1 << 8
const HWCAP_IWMMXT = 1 << 9
const HWCAP_CRUNCH = 1 << 10
const HWCAP_THUMBEE = 1 << 11
const HWCAP_NEON = 1 << 12
const HWCAP_VF_PV3 = 1 << 13
const HWCAP_VF_PV3_D16 = 1 << 14
const HWCAP_TLS = 1 << 15
const HWCAP_VF_PV4 = 1 << 16
const HWCAP_IDIVA = 1 << 17
const HWCAP_IDIVT = 1 << 18
const HWCAP_VFPD32 = 1 << 19
const HWCAP_LPAE = 1 << 20
const HWCAP_EVTSTRM = 1 << 21
const HWCAP2_AES = 1 << 0
const HWCAP2_PMULL = 1 << 1
const HWCAP2_SHA1 = 1 << 2
const HWCAP2_SHA2 = 1 << 3
const HWCAP2_CRC32 = 1 << 4

function init_options() {
    options = ([Option]) { Option { name: "pmull", feature: &arm.has_pmull }, Option { name: "sha1", feature: &arm.has_sha1 }, Option { name: "sha2", feature: &arm.has_sha2 }, Option { name: "swp", feature: &arm.has_swp }, Option { name: "thumb", feature: &arm.has_thumb }, Option { name: "thumbee", feature: &arm.has_thumbee }, Option { name: "tls", feature: &arm.has_tls }, Option { name: "vfp", feature: &arm.has_vfp }, Option { name: "vfpd32", feature: &arm.has_vfpd32 }, Option { name: "vfpv3", feature: &arm.has_vf_pv3 }, Option { name: "vfpv3d16", feature: &arm.has_vf_pv3_d16 }, Option { name: "vfpv4", feature: &arm.has_vf_pv4 }, Option { name: "half", feature: &arm.has_half }, Option { name: "26bit", feature: &arm.has26_bit }, Option { name: "fastmul", feature: &arm.has_fastmul }, Option { name: "fpa", feature: &arm.has_fpa }, Option { name: "edsp", feature: &arm.has_edsp }, Option { name: "java", feature: &arm.has_java }, Option { name: "iwmmxt", feature: &arm.has_iwmmxt }, Option { name: "crunch", feature: &arm.has_crunch }, Option { name: "neon", feature: &arm.has_neon }, Option { name: "idivt", feature: &arm.has_idivt }, Option { name: "idiva", feature: &arm.has_idiva }, Option { name: "lpae", feature: &arm.has_lpae }, Option { name: "evtstrm", feature: &arm.has_evtstrm }, Option { name: "aes", feature: &arm.has_aes }, Option { name: "crc32", feature: &arm.has_crc32 } }
}
