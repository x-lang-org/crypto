// Copyright 2022 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build loong64 && linux

module unix

import unsafe

export function select(nfd: integer, r: &FdSet, w: &FdSet, e: &FdSet, timeout: &Timeval) -> (integer, Error) {
    let mutable ts: &Timespec = nil
    if timeout != nil {
        ts = &Timespec { sec: timeout.sec, nsec: timeout.usec * 1000 }
    }
    return pselect6(nfd, r, w, e, ts, nil)
}

function timespec_from_statx_timestamp(x: StatxTimestamp) -> Timespec {
    return Timespec { sec: x.sec, nsec: (x.nsec as int64) }
}

export function fstatat(fd: integer, path: string, mutable stat_2: &Stat_t, flags: integer) -> Error {
    let r: Statx_t = Statx_t {}
    {
        let err = statx(fd, path, AT_NO_AUTOMOUNT | flags, STATX_BASIC_STATS, &r)
        if err != nil {
            return err
        }
    }
    stat_2.dev = mkdev(r.dev_major, r.dev_minor)
    stat_2.ino = r.ino
    stat_2.mode = (r.mode as uint32)
    stat_2.nlink = r.nlink
    stat_2.uid = r.uid
    stat_2.gid = r.gid
    stat_2.rdev = mkdev(r.rdev_major, r.rdev_minor)
    stat_2.size = (r.size as int64)
    stat_2.blksize = (r.blksize as int32)
    stat_2.blocks = (r.blocks as int64)
    stat_2.atim = timespec_from_statx_timestamp(r.atime)
    stat_2.mtim = timespec_from_statx_timestamp(r.mtime)
    stat_2.ctim = timespec_from_statx_timestamp(r.ctime)
    return nil
}

export function fstat(fd: integer, stat_2: &Stat_t) -> Error {
    return fstatat(fd, "", stat_2, AT_EMPTY_PATH)
}

export function stat(path: string, stat_2: &Stat_t) -> Error {
    return fstatat(AT_FDCWD, path, stat_2, 0)
}

export function lchown(path: string, uid: integer, gid: integer) -> Error {
    return fchownat_1(AT_FDCWD, path, uid, gid, AT_SYMLINK_NOFOLLOW)
}

export function lstat(path: string, stat_2: &Stat_t) -> Error {
    return fstatat(AT_FDCWD, path, stat_2, AT_SYMLINK_NOFOLLOW)
}

export function ustat(dev: integer, ubuf: &Ustat_t) -> Error {
    return ENOSYS
}

function set_timespec(sec: int64, nsec: int64) -> Timespec {
    return Timespec { sec: sec, nsec: nsec }
}

function set_timeval(sec: int64, usec: int64) -> Timeval {
    return Timeval { sec: sec, usec: usec }
}

export function getrlimit(resource: integer, rlim: &Rlimit) -> Error {
    let mutable err: Error = nil
    _ = err
    err = prlimit_1(0, resource, nil, rlim)
    return err
}

function futimesat_1(dirfd_1: integer, path: string, tv: &[Timeval; 2]) -> Error {
    if tv == nil {
        return utimensat_1(dirfd_1, path, nil, 0)
    }
    let ts = ([Timespec]) { nsec_to_timespec(timeval_to_nsec(tv[0])), nsec_to_timespec(timeval_to_nsec(tv[1])) }
    return utimensat_1(dirfd_1, path, (((&ts[0]) as unsafe::Pointer) as (&[Timespec; 2])), 0)
}

export function time(t: &Time_t) -> (Time_t, Error) {
    let tv: Timeval = Timeval {}
    let err = gettimeofday(&tv)
    if err != nil {
        return (0, err)
    }
    if t != nil {
        *t = (tv.sec as Time_t)
    }
    return ((tv.sec as Time_t), nil)
}

export function utime(path: string, buf: &Utimbuf) -> Error {
    if buf == nil {
        return utimes(path, nil)
    }
    let tv = ([Timeval]) { Timeval { sec: buf.actime }, Timeval { sec: buf.modtime } }
    return utimes(path, tv)
}

function utimes_1(path: string, tv: &[Timeval; 2]) -> Error {
    if tv == nil {
        return utimensat_1(AT_FDCWD, path, nil, 0)
    }
    let ts = ([Timespec]) { nsec_to_timespec(timeval_to_nsec(tv[0])), nsec_to_timespec(timeval_to_nsec(tv[1])) }
    return utimensat_1(AT_FDCWD, path, (((&ts[0]) as unsafe::Pointer) as (&[Timespec; 2])), 0)
}

export function (r: &PtraceRegs).pc() -> uint64 {
    return r.era
}

export function (mutable r: &PtraceRegs).set_pc(era: uint64) {
    r.era = era
}

export function (mutable iov: &Iovec).set_len(length: integer) {
    iov.len = (length as uint64)
}

export function (mutable msghdr: &Msghdr).set_controllen(length: integer) {
    msghdr.controllen = (length as uint64)
}

export function (mutable msghdr: &Msghdr).set_iovlen(length: integer) {
    msghdr.iovlen = (length as uint64)
}

export function (mutable cmsg: &Cmsghdr).set_len(length: integer) {
    cmsg.len = (length as uint64)
}

export function (mutable rsa: &RawSockaddrNFCLLCP).set_service_name_len(length: integer) {
    rsa.service_name_len = (length as uint64)
}

export function pause() -> Error {
    let (_, err) = ppoll_1(nil, 0, nil, nil)
    return err
}

export function renameat_1(olddirfd: integer, oldpath: string, newdirfd: integer, newpath: string) -> Error {
    return renameat2_1(olddirfd, oldpath, newdirfd, newpath, 0)
}

export function kexec_file_load(kernel_fd: integer, initrd_fd: integer, cmdline: string, flags: integer) -> Error {
    let mutable cmdline_len = cmdline.length()
    if cmdline_len > 0 {
        cmdline_len += 1
    }
    return kexec_file_load_1(kernel_fd, initrd_fd, cmdline_len, cmdline, flags)
}

export const SYS_FSTATAT = SYS_NEWFSTATAT
