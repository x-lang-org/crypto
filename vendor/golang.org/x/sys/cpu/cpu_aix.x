// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build aix

module cpu

// getsystemcfg constants
const SC_IMPL = 2
const IMPL_POWER8 = 0x10000
const IMPL_POWER9 = 0x20000

function arch_init() {
    let impl = getsystemcfg(SC_IMPL)
    if (impl & IMPL_POWER8) != 0 {
        ppc64.is_power8 = true
    }
    if (impl & IMPL_POWER9) != 0 {
        ppc64.is_power8 = true
        ppc64.is_power9 = true
    }
    initialized = true
}

function getsystemcfg(label_: integer) -> uint64 {
    let mutable n: uint64 = 0
    _ = n
    let (r0, _) = callgetsystemcfg(label_)
    n = (r0 as uint64)
    return n
}
