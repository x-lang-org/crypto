// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build arm && linux

module unix

import unsafe

function set_timespec(sec: int64, nsec: int64) -> Timespec {
    return Timespec { sec: (sec as int32), nsec: (nsec as int32) }
}

function set_timeval(sec: int64, usec: int64) -> Timeval {
    return Timeval { sec: (sec as int32), usec: (usec as int32) }
}

export function seek(fd: integer, offset: int64, whence: integer) -> (int64, Error) {
    let mutable newoffset: int64 = 0
    _ = newoffset
    let (_tmp, errno) = seek_1(fd, offset, whence)
    newoffset = _tmp
    if errno != 0 {
        return (0, errno)
    }
    return (newoffset, nil)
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

export function fadvise(fd: integer, offset: int64, length: int64, advice: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    let (_, _, e1) = syscall6(SYS_ARM_FADVISE64_64, (fd as uintptr), (advice as uintptr), (offset as uintptr), ((offset >> 32) as uintptr), (length as uintptr), ((length >> 32) as uintptr))
    if e1 != 0 {
        err = errno_err(e1)
    }
    return err
}

export function fstatfs_1(fd: integer, buf: &Statfs_t) -> Error {
    let mutable err: Error = nil
    _ = err
    let (_, _, e) = syscall(SYS_FSTATFS64, (fd as uintptr), unsafe::sizeof(*buf), ((buf as unsafe::Pointer) as uintptr))
    if e != 0 {
        err = e
    }
    return err
}

export function statfs_1(path: string, buf: &Statfs_t) -> Error {
    let mutable err: Error = nil
    _ = err
    let (pathp, _tmp) = byte_ptr_from_string(path)
    err = _tmp
    if err != nil {
        return err
    }
    let (_, _, e) = syscall(SYS_STATFS64, ((pathp as unsafe::Pointer) as uintptr), unsafe::sizeof(*buf), ((buf as unsafe::Pointer) as uintptr))
    if e != 0 {
        err = e
    }
    return err
}

function mmap_1(addr: uintptr, length: uintptr, prot: integer, flags: integer, fd: integer, offset: int64) -> (uintptr, Error) {
    let page = ((offset / 4096) as uintptr)
    if offset != ((page as int64) * 4096) {
        return (0, EINVAL)
    }
    return mmap2(addr, length, prot, flags, fd, page)
}

struct Rlimit32 {
    export cur: uint32 `json:"Cur" xml:"Cur,xdefault"`,
    export max: uint32 `json:"Max" xml:"Max,xdefault"`,
}

const RLIM_INF32 = ~(0 as uint32)

const RLIM_INF64 = ~(0 as uint64)

export function getrlimit(resource: integer, mutable rlim: &Rlimit) -> Error {
    let mutable err: Error = nil
    _ = err
    err = prlimit_1(0, resource, nil, rlim)
    if err != ENOSYS {
        return err
    }
    let rl = Rlimit32 {}
    err = getrlimit_1(resource, &rl)
    if err != nil {
        return err
    }
    if rl.cur == RLIM_INF32 {
        rlim.cur = RLIM_INF64
    } else {
        rlim.cur = (rl.cur as uint64)
    }
    if rl.max == RLIM_INF32 {
        rlim.max = RLIM_INF64
    } else {
        rlim.max = (rl.max as uint64)
    }
    return err
}

export function (r: &PtraceRegs).pc() -> uint64 {
    return (r.uregs[15] as uint64)
}

export function (mutable r: &PtraceRegs).set_pc(pc: uint64) {
    r.uregs[15] = (pc as uint32)
}

export function (mutable iov: &Iovec).set_len(length: integer) {
    iov.len = (length as uint32)
}

export function (mutable msghdr: &Msghdr).set_controllen(length: integer) {
    msghdr.controllen = (length as uint32)
}

export function (mutable msghdr: &Msghdr).set_iovlen(length: integer) {
    msghdr.iovlen = (length as uint32)
}

export function (mutable cmsg: &Cmsghdr).set_len(length: integer) {
    cmsg.len = (length as uint32)
}

export function (mutable rsa: &RawSockaddrNFCLLCP).set_service_name_len(length: integer) {
    rsa.service_name_len = (length as uint32)
}

export function sync_file_range(fd: integer, off: int64, n: int64, flags: integer) -> Error {
    return arm_sync_file_range(fd, flags, off, n)
}

export function kexec_file_load(kernel_fd: integer, initrd_fd: integer, cmdline: string, flags: integer) -> Error {
    let mutable cmdline_len = cmdline.length()
    if cmdline_len > 0 {
        cmdline_len += 1
    }
    return kexec_file_load_1(kernel_fd, initrd_fd, cmdline_len, cmdline, flags)
}
