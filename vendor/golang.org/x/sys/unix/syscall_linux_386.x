// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build 386 && linux

module unix

import unsafe

function set_timespec(sec: int64, nsec: int64) -> Timespec {
    return Timespec { sec: (sec as int32), nsec: (nsec as int32) }
}

function set_timeval(sec: int64, usec: int64) -> Timeval {
    return Timeval { sec: (sec as int32), usec: (usec as int32) }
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

// see linux/net.h
const SOCKET = 1
const BIND = 2
const CONNECT = 3
const LISTEN = 4
const ACCEPT = 5
const GETSOCKNAME = 6
const GETPEERNAME = 7
const SOCKETPAIR = 8
const SEND = 9
const RECV = 10
const SENDTO = 11
const RECVFROM = 12
const SHUTDOWN = 13
const SETSOCKOPT = 14
const GETSOCKOPT = 15
const SENDMSG = 16
const RECVMSG = 17
const ACCEPT4 = 18
const RECVMMSG = 19
const SENDMMSG = 20

function accept4_2(s: integer, rsa: &RawSockaddrAny, addrlen: &Socklen, flags: integer) -> (integer, Error) {
    let mutable fd: integer = 0
    _ = fd
    let mutable err: Error = nil
    _ = err
    let (_tmp, e) = socketcall(ACCEPT4, (s as uintptr), ((rsa as unsafe::Pointer) as uintptr), ((addrlen as unsafe::Pointer) as uintptr), (flags as uintptr), 0, 0)
    fd = _tmp
    if e != 0 {
        err = e
    }
    return (fd, err)
}

function getsockname_1(s: integer, rsa: &RawSockaddrAny, addrlen: &Socklen) -> Error {
    let mutable err: Error = nil
    _ = err
    let (_, e) = rawsocketcall(GETSOCKNAME, (s as uintptr), ((rsa as unsafe::Pointer) as uintptr), ((addrlen as unsafe::Pointer) as uintptr), 0, 0, 0)
    if e != 0 {
        err = e
    }
    return err
}

function getpeername_1(s: integer, rsa: &RawSockaddrAny, addrlen: &Socklen) -> Error {
    let mutable err: Error = nil
    _ = err
    let (_, e) = rawsocketcall(GETPEERNAME, (s as uintptr), ((rsa as unsafe::Pointer) as uintptr), ((addrlen as unsafe::Pointer) as uintptr), 0, 0, 0)
    if e != 0 {
        err = e
    }
    return err
}

function socketpair_1(domain: integer, typ: integer, flags: integer, fd: &[int32; 2]) -> Error {
    let mutable err: Error = nil
    _ = err
    let (_, e) = rawsocketcall(SOCKETPAIR, (domain as uintptr), (typ as uintptr), (flags as uintptr), ((fd as unsafe::Pointer) as uintptr), 0, 0)
    if e != 0 {
        err = e
    }
    return err
}

function bind_1(s: integer, addr: unsafe::Pointer, addrlen: Socklen) -> Error {
    let mutable err: Error = nil
    _ = err
    let (_, e) = socketcall(BIND, (s as uintptr), (addr as uintptr), (addrlen as uintptr), 0, 0, 0)
    if e != 0 {
        err = e
    }
    return err
}

function connect_1(s: integer, addr: unsafe::Pointer, addrlen: Socklen) -> Error {
    let mutable err: Error = nil
    _ = err
    let (_, e) = socketcall(CONNECT, (s as uintptr), (addr as uintptr), (addrlen as uintptr), 0, 0, 0)
    if e != 0 {
        err = e
    }
    return err
}

function socket_1(domain: integer, typ: integer, proto: integer) -> (integer, Error) {
    let mutable fd: integer = 0
    _ = fd
    let mutable err: Error = nil
    _ = err
    let (_tmp, e) = rawsocketcall(SOCKET, (domain as uintptr), (typ as uintptr), (proto as uintptr), 0, 0, 0)
    fd = _tmp
    if e != 0 {
        err = e
    }
    return (fd, err)
}

function getsockopt(s: integer, level: integer, name: integer, val: unsafe::Pointer, vallen: &Socklen) -> Error {
    let mutable err: Error = nil
    _ = err
    let (_, e) = socketcall(GETSOCKOPT, (s as uintptr), (level as uintptr), (name as uintptr), (val as uintptr), ((vallen as unsafe::Pointer) as uintptr), 0)
    if e != 0 {
        err = e
    }
    return err
}

function setsockopt(s: integer, level: integer, name: integer, val: unsafe::Pointer, vallen: uintptr) -> Error {
    let mutable err: Error = nil
    _ = err
    let (_, e) = socketcall(SETSOCKOPT, (s as uintptr), (level as uintptr), (name as uintptr), (val as uintptr), vallen, 0)
    if e != 0 {
        err = e
    }
    return err
}

function recvfrom_1(s: integer, p: [byte], flags: integer, from: &RawSockaddrAny, fromlen: &Socklen) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let mutable base: uintptr = 0
    if p.length() > 0 {
        base = (((&p[0]) as unsafe::Pointer) as uintptr)
    }
    let (_tmp, e) = socketcall(RECVFROM, (s as uintptr), base, (p.length() as uintptr), (flags as uintptr), ((from as unsafe::Pointer) as uintptr), ((fromlen as unsafe::Pointer) as uintptr))
    n = _tmp
    if e != 0 {
        err = e
    }
    return (n, err)
}

function sendto_1(s: integer, p: [byte], flags: integer, to: unsafe::Pointer, addrlen: Socklen) -> Error {
    let mutable err: Error = nil
    _ = err
    let mutable base: uintptr = 0
    if p.length() > 0 {
        base = (((&p[0]) as unsafe::Pointer) as uintptr)
    }
    let (_, e) = socketcall(SENDTO, (s as uintptr), base, (p.length() as uintptr), (flags as uintptr), (to as uintptr), (addrlen as uintptr))
    if e != 0 {
        err = e
    }
    return err
}

function recvmsg_1(s: integer, msg: &Msghdr, flags: integer) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let (_tmp, e) = socketcall(RECVMSG, (s as uintptr), ((msg as unsafe::Pointer) as uintptr), (flags as uintptr), 0, 0, 0)
    n = _tmp
    if e != 0 {
        err = e
    }
    return (n, err)
}

function sendmsg_1(s: integer, msg: &Msghdr, flags: integer) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let (_tmp, e) = socketcall(SENDMSG, (s as uintptr), ((msg as unsafe::Pointer) as uintptr), (flags as uintptr), 0, 0, 0)
    n = _tmp
    if e != 0 {
        err = e
    }
    return (n, err)
}

export function listen(s: integer, n: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    let (_, e) = socketcall(LISTEN, (s as uintptr), (n as uintptr), 0, 0, 0, 0)
    if e != 0 {
        err = e
    }
    return err
}

export function shutdown(s: integer, how: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    let (_, e) = socketcall(SHUTDOWN, (s as uintptr), (how as uintptr), 0, 0, 0, 0)
    if e != 0 {
        err = e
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

export function (r: &PtraceRegs).pc() -> uint64 {
    return ((r.eip as uint32) as uint64)
}

export function (mutable r: &PtraceRegs).set_pc(pc: uint64) {
    r.eip = (pc as int32)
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
