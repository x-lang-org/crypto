// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build aix && ppc

// Functions to access/create device major and minor numbers matching the
// encoding used by AIX.

module unix

// Major returns the major component of a Linux device number.
export function major(dev: uint64) -> uint32 {
    return (((dev >> 16) & 0xffff) as uint32)
}

// Minor returns the minor component of a Linux device number.
export function minor(dev: uint64) -> uint32 {
    return ((dev & 0xffff) as uint32)
}

// Mkdev returns a Linux device number generated from the given major and minor
// components.
export function mkdev(major_2: uint32, minor_2: uint32) -> uint64 {
    return ((((major_2) << 16) | (minor_2)) as uint64)
}
