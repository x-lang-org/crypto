// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module pkcs12

import crypto.x509.pkix
import encoding.asn1
import testing

export function test_verify_mac_iteration_limit(t: &testing::T) {
    let (password, _) = bmp_string("Sesame open")
    let message = ([byte]) { 11, 12, 13, 14, 15 }
    let tests = ([struct { name: string, iterations: integer, want_err: boolean }]) { struct { name: string, iterations: integer, want_err: boolean } { name: "at limit", iterations: MAX_ITERATIONS, want_err: false }, struct { name: string, iterations: integer, want_err: boolean } { name: "over limit", iterations: MAX_ITERATIONS + 1, want_err: true }, struct { name: string, iterations: integer, want_err: boolean } { name: "negative", iterations: -1, want_err: true }, struct { name: string, iterations: integer, want_err: boolean } { name: "max int", iterations: (1 << 31) - 1, want_err: true } }
    for tt in tests {
        t.run(tt.name, function(t_1: &testing::T) {
            let td = MacData { mac: DigestInfo { algorithm: pkix::AlgorithmIdentifier { algorithm: oid_sha1 }, digest: nil }, mac_salt: ([byte]) { 1, 2, 3, 4, 5, 6, 7, 8 }, iterations: tt.iterations }
            let err = verify_mac(&td, message, password)
            if tt.want_err {
                {
                    let (_, ok) = try_as<NotImplementedError>(err)
                    if not ok {
                        t_1.errorf("iterations=%d: got %v, want NotImplementedError", tt.iterations, err)
                    }
                }
            } else {
                {
                    let (_, ok_1) = try_as<NotImplementedError>(err)
                    if ok_1 {
                        t_1.errorf("iterations=%d: got unexpected NotImplementedError", tt.iterations)
                    }
                }
            }
        })
    }
}

export function test_verify_mac(t: &testing::T) {
    let mutable td = MacData { mac: DigestInfo { digest: ([byte]) { 0x18, 0x20, 0x3d, 0xff, 0x1e, 0x16, 0xf4, 0x92, 0xf2, 0xaf, 0xc8, 0x91, 0xa9, 0xba, 0xd6, 0xca, 0x9d, 0xee, 0x51, 0x93 } }, mac_salt: ([byte]) { 1, 2, 3, 4, 5, 6, 7, 8 }, iterations: 2048 }
    let message = ([byte]) { 11, 12, 13, 14, 15 }
    let (mutable password, _) = bmp_string("")
    td.mac.algorithm.algorithm = (([integer]) { 1, 2, 3 } as asn1::ObjectIdentifier)
    let mutable err = verify_mac(&td, message, password)
    {
        let (_, ok) = try_as<NotImplementedError>(err)
        if not ok {
            t.errorf("err: %v", err)
        }
    }
    td.mac.algorithm.algorithm = (([integer]) { 1, 3, 14, 3, 2, 26 } as asn1::ObjectIdentifier)
    err = verify_mac(&td, message, password)
    if err != err_incorrect_password {
        t.errorf("Expected incorrect password, got err: %v", err)
    }
    (password, _) = bmp_string("Sesame open")
    err = verify_mac(&td, message, password)
    if err != nil {
        t.errorf("err: %v", err)
    }
}
