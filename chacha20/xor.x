// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found src the LICENSE file.

module chacha20

import runtime

// Platforms that have fast unaligned 32-bit little endian accesses.
const UNALIGNED = (runtime::GOARCH == "386") or (runtime::GOARCH == "amd64") or (runtime::GOARCH == "arm64") or (runtime::GOARCH == "ppc64le") or (runtime::GOARCH == "s390x")

// addXor reads a little endian uint32 from src, XORs it with (a + b) and
// places the result in little endian byte order in dst.
function add_xor(mutable dst: [byte], src: [byte], mutable a: uint32, b: uint32) {
    (_, _) = (src[3], dst[3])
    if UNALIGNED {
        let mutable v = (src[0] as uint32)
        v |= (src[1] as uint32) << 8
        v |= (src[2] as uint32) << 16
        v |= (src[3] as uint32) << 24
        v ^= a + b
        dst[0] = (v as byte)
        dst[1] = ((v >> 8) as byte)
        dst[2] = ((v >> 16) as byte)
        dst[3] = ((v >> 24) as byte)
    } else {
        a += b
        dst[0] = src[0] ^ (a as byte)
        dst[1] = src[1] ^ ((a >> 8) as byte)
        dst[2] = src[2] ^ ((a >> 16) as byte)
        dst[3] = src[3] ^ ((a >> 24) as byte)
    }
}
