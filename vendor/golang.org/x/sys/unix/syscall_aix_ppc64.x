// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build aix && ppc64

module unix

function set_timespec(sec: int64, nsec: int64) -> Timespec {
    return Timespec { sec: sec, nsec: nsec }
}

function set_timeval(sec: int64, usec: int64) -> Timeval {
    return Timeval { sec: (sec as int64), usec: (usec as int32) }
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

// In order to only have Timespec structure, type of Stat_t's fields
// Atim, Mtim and Ctim is changed from StTimespec to Timespec during
// ztypes generation.
// On ppc64, Timespec.Nsec is an int64 while StTimespec.Nsec is an
// int32, so the fields' value must be modified.
function fix_stat_tim_fields(mutable stat_2: &Stat_t) {
    stat_2.atim.nsec >>= 32
    stat_2.mtim.nsec >>= 32
    stat_2.ctim.nsec >>= 32
}

export function fstat(fd: integer, stat_2: &Stat_t) -> Error {
    let err = fstat_1(fd, stat_2)
    if err != nil {
        return err
    }
    fix_stat_tim_fields(stat_2)
    return nil
}

export function fstatat(dirfd_1: integer, path: string, stat_2: &Stat_t, flags: integer) -> Error {
    let err = fstatat_2(dirfd_1, path, stat_2, flags)
    if err != nil {
        return err
    }
    fix_stat_tim_fields(stat_2)
    return nil
}

export function lstat(path: string, stat_2: &Stat_t) -> Error {
    let err = lstat_1(path, stat_2)
    if err != nil {
        return err
    }
    fix_stat_tim_fields(stat_2)
    return nil
}

export function stat(path: string, statptr: &Stat_t) -> Error {
    let err = stat_1(path, statptr)
    if err != nil {
        return err
    }
    fix_stat_tim_fields(statptr)
    return nil
}
