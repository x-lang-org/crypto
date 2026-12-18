// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build !purego

// Package alias implements memory aliasing tests.

module alias

import unsafe

// AnyOverlap reports whether x and y share memory at any (not necessarily
// corresponding) index. The memory beyond the slice length is ignored.
export function any_overlap(x: [byte], y: [byte]) -> boolean {
    return (x.length() > 0) and (y.length() > 0) and ((((&x[0]) as unsafe::Pointer) as uintptr) <= (((&y[y.length() - 1]) as unsafe::Pointer) as uintptr)) and ((((&y[0]) as unsafe::Pointer) as uintptr) <= (((&x[x.length() - 1]) as unsafe::Pointer) as uintptr))
}

// InexactOverlap reports whether x and y share memory at any non-corresponding
// index. The memory beyond the slice length is ignored. Note that x and y can
// have different lengths and still not have any inexact overlap.
//
// InexactOverlap can be used to implement the requirements of the crypto/cipher
// AEAD, Block, BlockMode and Stream interfaces.
export function inexact_overlap(x: [byte], y: [byte]) -> boolean {
    if (x.length() == 0) or (y.length() == 0) or (&x[0] == &y[0]) {
        return false
    }
    return any_overlap(x, y)
}
