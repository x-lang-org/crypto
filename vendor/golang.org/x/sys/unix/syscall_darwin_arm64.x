// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build arm64 && darwin

module unix

import syscall as syscall_pkg

function set_timespec(sec: int64, nsec: int64) -> Timespec {
    return Timespec { sec: sec, nsec: nsec }
}

function set_timeval(sec: int64, usec: int64) -> Timeval {
    return Timeval { sec: sec, usec: (usec as int32) }
}

export function set_kevent(mutable k: &Kevent_t, fd: integer, mode: integer, flags: integer) {
    k.ident = (fd as uint64)
    k.filter = (mode as int16)
    k.flags = (flags as uint16)
}

export function (mutable iov: &Iovec).set_len(length: integer) {
    iov.len = (length as uint64)
}

export function (mutable msghdr: &Msghdr).set_controllen(length: integer) {
    msghdr.controllen = (length as uint32)
}

export function (mutable msghdr: &Msghdr).set_iovlen(length: integer) {
    msghdr.iovlen = (length as int32)
}

export function (mutable cmsg: &Cmsghdr).set_len(length: integer) {
    cmsg.len = (length as uint32)
}

export extern function syscall9(num: uintptr, a1: uintptr, a2: uintptr, a3: uintptr, a4: uintptr, a5: uintptr, a6: uintptr, a7: uintptr, a8: uintptr, a9: uintptr) -> (uintptr, uintptr, syscall_pkg::Errno)
