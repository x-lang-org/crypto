// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cpu

// getAuxvFn is non-nil on Go 1.21+ (via runtime_auxv_go121.go init)
// on platforms that use auxv.
let mutable get_auxv_fn: () -> [uintptr]

function get_auxv() -> [uintptr] {
    if get_auxv_fn == nil {
        return nil
    }
    return get_auxv_fn()
}
