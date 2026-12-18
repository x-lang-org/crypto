// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Functions to access/create device major and minor numbers matching the
// encoding used in NetBSD's sys/types.h header.

module unix

// Major returns the major component of a NetBSD device number.
export function major(dev: uint64) -> uint32 {
    return (((dev & 0x000fff00) >> 8) as uint32)
}

// Minor returns the minor component of a NetBSD device number.
export function minor(dev: uint64) -> uint32 {
    let mutable minor_2 = (((dev & 0x000000ff) >> 0) as uint32)
    minor_2 |= (((dev & 0xfff00000) >> 12) as uint32)
    return minor_2
}

// Mkdev returns a NetBSD device number generated from the given major and minor
// components.
export function mkdev(major_2: uint32, minor_2: uint32) -> uint64 {
    let mutable dev = ((major_2 as uint64) << 8) & 0x000fff00
    dev |= ((minor_2 as uint64) << 12) & 0xfff00000
    dev |= ((minor_2 as uint64) << 0) & 0x000000ff
    return dev
}
