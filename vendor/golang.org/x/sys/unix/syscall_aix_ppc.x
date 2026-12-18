// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build aix && ppc

module unix

function set_timespec(sec: int64, nsec: int64) -> Timespec {
    return Timespec { sec: (sec as int32), nsec: (nsec as int32) }
}

function set_timeval(sec: int64, usec: int64) -> Timeval {
    return Timeval { sec: (sec as int32), usec: (usec as int32) }
}

export function (mutable iov: &Iovec).set_len(length: integer) {
    iov.len = (length as uint32)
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

export function fstat(fd: integer, stat_2: &Stat_t) -> Error {
    return fstat_1(fd, stat_2)
}

export function fstatat(dirfd_1: integer, path: string, stat_2: &Stat_t, flags: integer) -> Error {
    return fstatat_2(dirfd_1, path, stat_2, flags)
}

export function lstat(path: string, stat_2: &Stat_t) -> Error {
    return lstat_1(path, stat_2)
}

export function stat(path: string, statptr: &Stat_t) -> Error {
    return stat_1(path, statptr)
}
