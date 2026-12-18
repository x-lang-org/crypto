// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module rc2

import testing

export function benchmark_encrypt(b: &testing::B) {
    let (r, _) = new(([byte]) { 0, 0, 0, 0, 0, 0, 0, 0 }, 64)
    b.reset_timer()
    let src: [byte; 8] = ([byte; 8])::zero()
    {
        let mutable i = 0
        while i < b.n {
            r.encrypt(src[..], src[..])
            i += 1
        }
    }
}

export function benchmark_decrypt(b: &testing::B) {
    let (r, _) = new(([byte]) { 0, 0, 0, 0, 0, 0, 0, 0 }, 64)
    b.reset_timer()
    let src: [byte; 8] = ([byte; 8])::zero()
    {
        let mutable i = 0
        while i < b.n {
            r.decrypt(src[..], src[..])
            i += 1
        }
    }
}
