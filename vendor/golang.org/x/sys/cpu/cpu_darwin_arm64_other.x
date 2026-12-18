// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build darwin && arm64 && !gc

module cpu

import runtime

function doinit() {
    set_minimal_features()
    arm64.has_asimd = true
    arm64.has_fp = true
    arm64.has_aes = true
    arm64.has_pmull = true
    arm64.has_sha1 = true
    arm64.has_sha2 = true
    if runtime::GOOS != "ios" {
        arm64.has_crc32 = true
        arm64.has_atomics = true
        arm64.has_jscvt = true
    }
}
