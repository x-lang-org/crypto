// Copyright 2020 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build linux && (mips64 || mips64le)

module cpu

// HWCAP bits. These are exposed by the Linux kernel 5.4.
// CPU features
const HWCAP_MIPS_MSA = 1 << 1

function doinit() {
    mips64_x.has_msa = is_set(hw_cap, HWCAP_MIPS_MSA)
}

function is_set(hwc: uint, value: uint) -> boolean {
    return (hwc & value) != 0
}
