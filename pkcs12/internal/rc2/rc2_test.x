// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module rc2

import bytes
import encoding.hex
import testing

export function test_encrypt_decrypt(t: &testing::T) {
    let tests = ([struct { key: string, plain: string, cipher: string, t1: integer }]) { struct { key: string, plain: string, cipher: string, t1: integer } { key: "0000000000000000", plain: "0000000000000000", cipher: "ebb773f993278eff", t1: 63 }, struct { key: string, plain: string, cipher: string, t1: integer } { key: "ffffffffffffffff", plain: "ffffffffffffffff", cipher: "278b27e42e2f0d49", t1: 64 }, struct { key: string, plain: string, cipher: string, t1: integer } { key: "3000000000000000", plain: "1000000000000001", cipher: "30649edf9be7d2c2", t1: 64 }, struct { key: string, plain: string, cipher: string, t1: integer } { key: "88", plain: "0000000000000000", cipher: "61a8a244adacccf0", t1: 64 }, struct { key: string, plain: string, cipher: string, t1: integer } { key: "88bca90e90875a", plain: "0000000000000000", cipher: "6ccf4308974c267f", t1: 64 }, struct { key: string, plain: string, cipher: string, t1: integer } { key: "88bca90e90875a7f0f79c384627bafb2", plain: "0000000000000000", cipher: "1a807d272bbe5db1", t1: 64 }, struct { key: string, plain: string, cipher: string, t1: integer } { key: "88bca90e90875a7f0f79c384627bafb2", plain: "0000000000000000", cipher: "2269552ab0f85ca6", t1: 128 }, struct { key: string, plain: string, cipher: string, t1: integer } { key: "88bca90e90875a7f0f79c384627bafb216f80a6f85920584c42fceb0be255daf1e", plain: "0000000000000000", cipher: "5b78d3a43dfff1f1", t1: 129 } }
    for tt in tests {
        let (k, _) = hex::decode_string(tt.key)
        let (p, _) = hex::decode_string(tt.plain)
        let (c, _) = hex::decode_string(tt.cipher)
        let (b, _) = new(k, tt.t1)
        let dst: [byte; 8] = ([byte; 8])::zero()
        b.encrypt(dst[..], p)
        if not bytes::equal(dst[..], c) {
            t.errorf("encrypt failed: got % 2x wanted % 2x\n", dst, c)
        }
        b.decrypt(dst[..], c)
        if not bytes::equal(dst[..], p) {
            t.errorf("decrypt failed: got % 2x wanted % 2x\n", dst, p)
        }
    }
}
