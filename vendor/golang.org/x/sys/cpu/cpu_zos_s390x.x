// Copyright 2020 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cpu

function init_s390_xbase() {
    let facilities = stfle()
    s390_x.has_zarch = facilities.has(ZARCH)
    s390_x.has_stfle = facilities.has(STFLEF)
    s390_x.has_ldisp = facilities.has(LDISP)
    s390_x.has_eimm = facilities.has(EIMM)
    s390_x.has_etf3_eh = facilities.has(ETF3EH)
    s390_x.has_dfp = facilities.has(DFP)
    s390_x.has_msa = facilities.has(MSA)
    s390_x.has_vx = facilities.has(VX)
    if s390_x.has_vx {
        s390_x.has_vxe = facilities.has(VXE)
    }
}
