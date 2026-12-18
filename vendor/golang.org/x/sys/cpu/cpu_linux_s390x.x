// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cpu

// bit mask values from /usr/include/bits/hwcap.h
const HWCAP_ZARCH = 2
const HWCAP_STFLE = 4
const HWCAP_MSA = 8
const HWCAP_LDISP = 16
const HWCAP_EIMM = 32
const HWCAP_DFP = 64
const HWCAP_ETF3_EH = 256
const HWCAP_VX = 2048
const HWCAP_VXE = 8192

function init_s390_xbase() {
    let has = function(feature_mask: uint) -> boolean {
        return (hw_cap & feature_mask) == feature_mask
    }
    s390_x.has_zarch = has(HWCAP_ZARCH)
    s390_x.has_stfle = has(HWCAP_STFLE)
    s390_x.has_ldisp = has(HWCAP_LDISP)
    s390_x.has_eimm = has(HWCAP_EIMM)
    s390_x.has_etf3_eh = has(HWCAP_ETF3_EH)
    s390_x.has_dfp = has(HWCAP_DFP)
    s390_x.has_msa = has(HWCAP_MSA)
    s390_x.has_vx = has(HWCAP_VX)
    if s390_x.has_vx {
        s390_x.has_vxe = has(HWCAP_VXE)
    }
}
