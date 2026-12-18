// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Functions to access/create device major and minor numbers matching the
// encoding used by the Linux kernel and glibc.
//
// The information below is extracted and adapted from bits/sysmacros.h in the
// glibc sources:
//
// dev_t in glibc is 64-bit, with 32-bit major and minor numbers. glibc's
// default encoding is MMMM Mmmm mmmM MMmm, where M is a hex digit of the major
// number and m is a hex digit of the minor number. This is backward compatible
// with legacy systems where dev_t is 16 bits wide, encoded as MMmm. It is also
// backward compatible with the Linux kernel, which for some architectures uses
// 32-bit dev_t, encoded as mmmM MMmm.

module unix

// Major returns the major component of a Linux device number.
export function major(dev: uint64) -> uint32 {
    let mutable major_2 = (((dev & 0x00000000000fff00) >> 8) as uint32)
    major_2 |= (((dev & 0xfffff00000000000) >> 32) as uint32)
    return major_2
}

// Minor returns the minor component of a Linux device number.
export function minor(dev: uint64) -> uint32 {
    let mutable minor_2 = (((dev & 0x00000000000000ff) >> 0) as uint32)
    minor_2 |= (((dev & 0x00000ffffff00000) >> 12) as uint32)
    return minor_2
}

// Mkdev returns a Linux device number generated from the given major and minor
// components.
export function mkdev(major_2: uint32, minor_2: uint32) -> uint64 {
    let mutable dev = ((major_2 as uint64) & 0x00000fff) << 8
    dev |= ((major_2 as uint64) & 0xfffff000) << 32
    dev |= ((minor_2 as uint64) & 0x000000ff) << 0
    dev |= ((minor_2 as uint64) & 0xffffff00) << 12
    return dev
}
