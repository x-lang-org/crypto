// Copyright 2022 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build !aix && !linux && (ppc64 || ppc64le)

module cpu

function arch_init() {
    ppc64.is_power8 = true
    initialized = true
}
