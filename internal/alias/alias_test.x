// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module alias

import testing

let mutable a: [byte; 100]
let mutable b: [byte; 100]

let aliasing_tests = ([struct { x: [byte], y: [byte], any_overlap: boolean, inexact_overlap: boolean }]) { struct { x: [byte], y: [byte], any_overlap: boolean, inexact_overlap: boolean } { x: a[..], y: b[..], any_overlap: false, inexact_overlap: false }, struct { x: [byte], y: [byte], any_overlap: boolean, inexact_overlap: boolean } { x: a[..], y: b[..<0], any_overlap: false, inexact_overlap: false }, struct { x: [byte], y: [byte], any_overlap: boolean, inexact_overlap: boolean } { x: a[..], y: b[..<50], any_overlap: false, inexact_overlap: false }, struct { x: [byte], y: [byte], any_overlap: boolean, inexact_overlap: boolean } { x: a[40..<50], y: a[50..<60], any_overlap: false, inexact_overlap: false }, struct { x: [byte], y: [byte], any_overlap: boolean, inexact_overlap: boolean } { x: a[40..<50], y: a[60..<70], any_overlap: false, inexact_overlap: false }, struct { x: [byte], y: [byte], any_overlap: boolean, inexact_overlap: boolean } { x: a[..<51], y: a[50..], any_overlap: true, inexact_overlap: true }, struct { x: [byte], y: [byte], any_overlap: boolean, inexact_overlap: boolean } { x: a[..], y: a[..], any_overlap: true, inexact_overlap: false }, struct { x: [byte], y: [byte], any_overlap: boolean, inexact_overlap: boolean } { x: a[..<50], y: a[..<60], any_overlap: true, inexact_overlap: false }, struct { x: [byte], y: [byte], any_overlap: boolean, inexact_overlap: boolean } { x: a[..], y: nil, any_overlap: false, inexact_overlap: false }, struct { x: [byte], y: [byte], any_overlap: boolean, inexact_overlap: boolean } { x: nil, y: nil, any_overlap: false, inexact_overlap: false }, struct { x: [byte], y: [byte], any_overlap: boolean, inexact_overlap: boolean } { x: a[..], y: a[..<0], any_overlap: false, inexact_overlap: false }, struct { x: [byte], y: [byte], any_overlap: boolean, inexact_overlap: boolean } { x: a[..<10], y: a[..<10].with_max_capacity(20), any_overlap: true, inexact_overlap: false }, struct { x: [byte], y: [byte], any_overlap: boolean, inexact_overlap: boolean } { x: a[..<10], y: a[5..<10].with_max_capacity(20), any_overlap: true, inexact_overlap: true } }

function test_aliasing_1(t: &testing::T, i: integer, x: [byte], y: [byte], any_overlap_1: boolean, inexact_overlap_1: boolean) {
    let any_1 = any_overlap(x, y)
    if any_1 != any_overlap_1 {
        t.errorf("%d: wrong AnyOverlap result, expected %v, got %v", i, any_overlap_1, any_1)
    }
    let inexact = inexact_overlap(x, y)
    if inexact != inexact_overlap_1 {
        t.errorf("%d: wrong InexactOverlap result, expected %v, got %v", i, inexact_overlap_1, any_1)
    }
}

export function test_aliasing(t: &testing::T) {
    for (i, tt) in aliasing_tests {
        test_aliasing_1(t, i, tt.x, tt.y, tt.any_overlap, tt.inexact_overlap)
        test_aliasing_1(t, i, tt.y, tt.x, tt.any_overlap, tt.inexact_overlap)
    }
}
