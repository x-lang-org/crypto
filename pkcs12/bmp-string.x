// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module pkcs12

import errors
import unicode.utf16

// bmpString returns s encoded in UCS-2 with a zero terminator.
function bmp_string(s: string) -> ([byte], Error) {
    let mutable ret = ([byte])::with_capacity((2 * s.length()) + 2)
    for r in s {
        {
            let (t, _) = utf16::encode_rune(r)
            if t != 0xfffd {
                return (nil, errors::new("pkcs12: string contains characters that cannot be encoded in UCS-2"))
            }
        }
        ret = ret.appending_all([((r / 256) as byte), ((r % 256) as byte)])
    }
    return (ret.appending_all([0, 0]), nil)
}

function decode_bmp_string(mutable bmp_string_1: [byte]) -> (string, Error) {
    if (bmp_string_1.length() % 2) != 0 {
        return ("", errors::new("pkcs12: odd-length BMP string"))
    }
    {
        let l = bmp_string_1.length()
        if (l >= 2) and (bmp_string_1[l - 1] == 0) and (bmp_string_1[l - 2] == 0) {
            bmp_string_1 = bmp_string_1[..<l - 2]
        }
    }
    let mutable s = ([uint16])::with_capacity(bmp_string_1.length() / 2)
    while bmp_string_1.length() > 0 {
        s = s.appending(((bmp_string_1[0] as uint16) << 8) + (bmp_string_1[1] as uint16))
        bmp_string_1 = bmp_string_1[2..]
    }
    return ((utf16::decode(s) as string), nil)
}
