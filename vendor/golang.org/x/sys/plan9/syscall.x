// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build plan9

// Package plan9 contains an interface to the low-level operating system
// primitives. OS details vary depending on the underlying system, and
// by default, godoc will display the OS-specific documentation for the current
// system. If you want godoc to display documentation for another
// system, set $GOOS and $GOARCH to the desired system. For example, if
// you want to view documentation for freebsd/arm on linux/amd64, set $GOOS
// to freebsd and $GOARCH to arm.
//
// The primary use of this package is inside other packages that provide a more
// portable interface to the system, such as "os", "time" and "net".  Use
// those packages rather than this one if you can.
//
// For details of the functions and data types in this package consult
// the manuals for the appropriate operating system.
//
// These calls return err == nil to indicate success; otherwise
// err represents an operating system error describing the failure and
// holds a value of type syscall.ErrorString.

module plan9

import bytes
import strings
import unsafe

// ByteSliceFromString returns a NUL-terminated slice of bytes
// containing the text of s. If s contains a NUL byte at any
// location, it returns (nil, EINVAL).
export function byte_slice_from_string(s: string) -> ([byte], Error) {
    if strings::index_byte(s, 0) != -1 {
        return (nil, einval)
    }
    let a = ([byte])::with_length(s.length() + 1)
    a.copy_from(s)
    return (a, nil)
}

// BytePtrFromString returns a pointer to a NUL-terminated array of
// bytes containing the text of s. If s contains a NUL byte at any
// location, it returns (nil, EINVAL).
export function byte_ptr_from_string(s: string) -> (&byte, Error) {
    let (a, err) = byte_slice_from_string(s)
    if err != nil {
        return (nil, err)
    }
    return (&a[0], nil)
}

// ByteSliceToString returns a string form of the text represented by the slice s, with a terminating NUL and any
// bytes after the NUL removed.
export function byte_slice_to_string(mutable s: [byte]) -> string {
    {
        let i = bytes::index_byte(s, 0)
        if i != -1 {
            s = s[..<i]
        }
    }
    return (s as string)
}

// BytePtrToString takes a pointer to a sequence of text and returns the corresponding string.
// If the pointer is nil, it returns the empty string. It assumes that the text sequence is terminated
// at a zero byte; if the zero byte is not present, the program may crash.
export function byte_ptr_to_string(p: &byte) -> string {
    if p == nil {
        return ""
    }
    if *p == 0 {
        return ""
    }
    let mutable n = 0
    {
        let mutable ptr = (p as unsafe::Pointer)
        while *(ptr as (&byte)) != 0 {
            ptr = (((ptr as uintptr) + 1) as unsafe::Pointer)
            n += 1
        }
    }
    return (unsafe::slice(p, n) as string)
}

// Single-word zero for use when we need a valid pointer to 0 bytes.
// See mksyscall.pl.
let mutable zero: uintptr

export function (ts: &Timespec).unix() -> (int64, int64) {
    return ((ts.sec as int64), (ts.nsec as int64))
}

export function (tv: &Timeval).unix() -> (int64, int64) {
    return ((tv.sec as int64), (tv.usec as int64) * 1000)
}

export function (ts: &Timespec).nano() -> int64 {
    return ((ts.sec as int64) * 1e9) + (ts.nsec as int64)
}

export function (tv: &Timeval).nano() -> int64 {
    return ((tv.sec as int64) * 1e9) + ((tv.usec as int64) * 1000)
}

// use is a no-op, but the compiler cannot see that it is.
// Calling use(p) ensures that p is kept live until that point.
//
//x:noescape
extern function use(p: unsafe::Pointer)
