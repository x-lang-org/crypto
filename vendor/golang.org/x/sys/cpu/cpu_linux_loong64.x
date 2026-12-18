// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cpu

// HWCAP bits. These are exposed by the Linux kernel.
const HWCAP_LOONGARCH_LSX = 1 << 4
const HWCAP_LOONGARCH_LASX = 1 << 5

function doinit() {
    loong64.has_lsx = hwc_is_set(hw_cap, HWCAP_LOONGARCH_LSX)
    loong64.has_lasx = hwc_is_set(hw_cap, HWCAP_LOONGARCH_LASX)
}

function hwc_is_set(hwc: uint, val: uint) -> boolean {
    return (hwc & val) != 0
}
