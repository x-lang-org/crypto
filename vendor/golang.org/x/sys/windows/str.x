// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build windows

module windows

function itoa(mutable val: integer) -> string {
    if val < 0 {
        return "-" + itoa(-val)
    }
    let mutable buf: [byte; 32] = ([byte; 32])::zero()
    let mutable i = buf.length() - 1
    while val >= 10 {
        buf[i] = (((val % 10) + '0') as byte)
        i -= 1
        val /= 10
    }
    buf[i] = ((val + '0') as byte)
    return (buf[i..] as string)
}
