// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module pkcs12

import bytes
import encoding.hex
import testing

let bmp_string_tests = ([struct { in: string, expected_hex: string, should_fail: boolean }]) { struct { in: string, expected_hex: string, should_fail: boolean } { in: "", expected_hex: "0000", should_fail: false }, struct { in: string, expected_hex: string, should_fail: boolean } { in: "Beavis", expected_hex: "0042006500610076006900730000", should_fail: false }, struct { in: string, expected_hex: string, should_fail: boolean } { in: "\u2115 - Double-struck N", expected_hex: "21150020002d00200044006f00750062006c0065002d00730074007200750063006b0020004e0000", should_fail: false }, struct { in: string, expected_hex: string, should_fail: boolean } { in: "\U0001f000 East wind (Mahjong)", expected_hex: "", should_fail: true } }

export function test_bmp_string(t: &testing::T) {
    for (i, test) in bmp_string_tests {
        let (expected, mutable err) = hex::decode_string(test.expected_hex)
        if err != nil {
            t.fatalf("#%d: failed to decode expectation", i)
        }
        let (out, _tmp) = bmp_string(test.in)
        err = _tmp
        if (err == nil) and test.should_fail {
            t.errorf("#%d: expected to fail, but produced %x", i, out)
            continue
        }
        if (err != nil) and not test.should_fail {
            t.errorf("#%d: failed unexpectedly: %s", i, err)
            continue
        }
        if not test.should_fail {
            if not bytes::equal(out, expected) {
                t.errorf("#%d: expected %s, got %x", i, test.expected_hex, out)
                continue
            }
            let (round_trip, mutable err_1) = decode_bmp_string(out)
            if err_1 != nil {
                t.errorf("#%d: decoding output gave an error: %s", i, err_1)
                continue
            }
            if round_trip != test.in {
                t.errorf("#%d: decoding output resulted in %q, but it should have been %q", i, round_trip, test.in)
                continue
            }
        }
    }
}
