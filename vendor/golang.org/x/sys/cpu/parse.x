// Copyright 2022 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cpu

import strconv

// parseRelease parses a dot-separated version number from the prefix
// of rel. It returns ok=true only if at least the major and minor
// components were successfully parsed; the patch component is
// best-effort. Trailing vendor or build suffixes such as
// "-generic", "+", "_hi3535", or "-rc1" are ignored.
//
// This is a copy of the Go runtime's parseRelease from
// https://golang.org/cl/209597, updated in https://golang.org/cl/781800.
function parse_release(mutable rel: string) -> (integer, integer, integer, boolean) {
    let mutable major: integer = 0
    _ = major
    let mutable minor: integer = 0
    _ = minor
    let mutable patch: integer = 0
    _ = patch
    let mutable ok: boolean = false
    _ = ok
    let next = function() -> (integer, boolean, boolean) {
        let mutable n: integer = 0
        _ = n
        let mutable i = 0
        while (i < rel.length()) and (rel[i] >= '0') and (rel[i] <= '9') {
            i += 1
        }
        if i == 0 {
            return (0, false, false)
        }
        let (_tmp, err) = strconv::atoi(rel[..<i])
        n = _tmp
        if err != nil {
            return (0, false, false)
        }
        if (i < rel.length()) and (rel[i] == '.') {
            rel = rel[i + 1..]
            return (n, true, true)
        }
        rel = ""
        return (n, false, true)
    }
    let mutable more_1: boolean = false
    {
        (major, more_1, ok) = next()
        if not ok or not more_1 {
            return (0, 0, 0, false)
        }
    }
    {
        (minor, more_1, ok) = next()
        if not ok {
            return (0, 0, 0, false)
        }
    }
    if not more_1 {
        return (major, minor, 0, true)
    }
    (patch, _, _) = next()
    return (major, minor, patch, true)
}
