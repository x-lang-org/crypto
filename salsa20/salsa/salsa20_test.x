// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build (amd64 || loong64) && !purego && gc

module salsa

import bytes
import testing

export function test_counter_overflow(t: &testing::T) {
    let in = ([byte])::with_length(4096)
    let key = (function() -> &[byte; 32] { let mutable v = ([byte; 32]) { 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2 }; return &v })()
    for (n, counter) in ([&[byte; 16]]) { (function() -> &[byte; 16] { let mutable v = ([byte; 16]) { 0, 1, 2, 3, 4, 5, 6, 7, 0, 0, 0, 0, 0, 0, 0, 0 }; return &v })(), (function() -> &[byte; 16] { let mutable v = ([byte; 16]) { 0, 1, 2, 3, 4, 5, 6, 7, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff }; return &v })(), (function() -> &[byte; 16] { let mutable v = ([byte; 16]) { 0, 1, 2, 3, 4, 5, 6, 7, 1, 2, 3, 4, 0xff, 0xff, 0xff, 0xff }; return &v })() } {
        let out = ([byte])::with_length(4096)
        xor_key_stream(out, in, counter, key)
        let out_generic = ([byte])::with_length(4096)
        generic_xor_key_stream(out_generic, in, counter, key)
        if not bytes::equal(out, out_generic) {
            t.errorf("%d: assembly and go implementations disagree", n)
        }
    }
}

// TestUnalignedLengths verifies that input lengths that are not multiples of
// the 256-byte main loop produce the same keystream as the generic
// implementation. This is a regression test for the LoongArch LSX keystream
// reuse bug (golang/go#81939), where the <256-byte tail reused the keystream
// vectors of the previous 256-byte iteration instead of generating fresh
// blocks.
export function test_unaligned_lengths(t: &testing::T) {
    let key = (function() -> &[byte; 32] { let mutable v = ([byte; 32]) { 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2 }; return &v })()
    let counter = (function() -> &[byte; 16] { let mutable v = ([byte; 16]) { 0, 1, 2, 3, 4, 5, 6, 7 }; return &v })()
    let mutable sizes = ([integer]) { 0, 1, 255, 256, 257, 384, 511, 512, 513, 767, 768, 769 }
    {
        let mutable n = 1
        while n <= ((2 * 256) + 64) {
            sizes = sizes.appending(n)
            n += 1
        }
    }
    for n_1 in sizes {
        let mutable in = ([byte])::with_length(n_1)
        for i in 0..<in.length() {
            in[i] = (i as byte)
        }
        let out = ([byte])::with_length(n_1)
        let out_generic = ([byte])::with_length(n_1)
        xor_key_stream(out, in, counter, key)
        generic_xor_key_stream(out_generic, in, counter, key)
        if not bytes::equal(out, out_generic) {
            t.errorf("n=%d: assembly and go implementations disagree", n_1)
        }
    }
}
