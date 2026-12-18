// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris || zos

module unix

// Set adds fd to the set fds.
export function (mutable fds: &FdSet).set(fd: integer) {
    fds.bits[fd / NFDBITS] |= (1 << ((fd as uintptr) % NFDBITS))
}

// Clear removes fd from the set fds.
export function (mutable fds: &FdSet).clear(fd: integer) {
    fds.bits[fd / NFDBITS] &= ~(1 << ((fd as uintptr) % NFDBITS))
}

// IsSet returns whether fd is in the set fds.
export function (fds: &FdSet).is_set(fd: integer) -> boolean {
    return (fds.bits[fd / NFDBITS] & (1 << ((fd as uintptr) % NFDBITS))) != 0
}

// Zero clears the set fds.
export function (fds: &FdSet).zero() {
    clear(fds.bits[..])
}
