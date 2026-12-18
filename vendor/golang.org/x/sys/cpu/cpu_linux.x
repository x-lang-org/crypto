// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build !386 && !amd64 && !amd64p32 && !arm64

module cpu

function arch_init() {
    {
        let err = read_hwcap()
        if err != nil {
            return
        }
    }
    doinit()
    initialized = true
}
