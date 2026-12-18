// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build s390x && linux

module unix

import unsafe

export function time(t: &Time_t) -> (Time_t, Error) {
    let mutable err: Error = nil
    _ = err
    let tv: Timeval = Timeval {}
    err = gettimeofday(&tv)
    if err != nil {
        return (0, err)
    }
    if t != nil {
        *t = (tv.sec as Time_t)
    }
    return ((tv.sec as Time_t), nil)
}

function set_timespec(sec: int64, nsec: int64) -> Timespec {
    return Timespec { sec: sec, nsec: nsec }
}

function set_timeval(sec: int64, usec: int64) -> Timeval {
    return Timeval { sec: sec, usec: usec }
}

export function ioperm(from: integer, num: integer, on: integer) -> Error {
    return ENOSYS
}

export function iopl(level: integer) -> Error {
    return ENOSYS
}

export function (r: &PtraceRegs).pc() -> uint64 {
    return r.psw.addr
}

export function (mutable r: &PtraceRegs).set_pc(pc: uint64) {
    r.psw.addr = pc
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

// Linux on s390x uses the old mmap interface, which requires arguments to be passed in a struct.
// mmap2 also requires arguments to be passed in a struct; it is currently not exposed in <asm/unistd.h>.
function mmap_1(addr: uintptr, length: uintptr, prot: integer, flags: integer, fd: integer, offset: int64) -> (uintptr, Error) {
    let mutable xaddr: uintptr = 0
    _ = xaddr
    let mutable err: Error = nil
    _ = err
    let mmap_args = ([uintptr; 6]) { addr, length, (prot as uintptr), (flags as uintptr), (fd as uintptr), (offset as uintptr) }
    let (r0, _, e1) = syscall(SYS_MMAP, (((&mmap_args[0]) as unsafe::Pointer) as uintptr), 0, 0)
    xaddr = (r0 as uintptr)
    if e1 != 0 {
        err = errno_err(e1)
    }
    return (xaddr, err)
}

// On s390x Linux, all the socket calls go through an extra indirection.
// The arguments to the underlying system call (SYS_SOCKETCALL) are the
// number below and a pointer to an array of uintptr.
// see linux/net.h
const NET_SOCKET = 1
const NET_BIND = 2
const NET_CONNECT = 3
const NET_LISTEN = 4
const NET_ACCEPT = 5
const NET_GET_SOCK_NAME = 6
const NET_GET_PEER_NAME = 7
const NET_SOCKET_PAIR = 8
const NET_SEND = 9
const NET_RECV = 10
const NET_SEND_TO = 11
const NET_RECV_FROM = 12
const NET_SHUTDOWN = 13
const NET_SET_SOCK_OPT = 14
const NET_GET_SOCK_OPT = 15
const NET_SEND_MSG = 16
const NET_RECV_MSG = 17
const NET_ACCEPT4 = 18
const NET_RECV_M_MSG = 19
const NET_SEND_M_MSG = 20

function accept4_2(s: integer, rsa: &RawSockaddrAny, addrlen: &Socklen, flags: integer) -> (integer, Error) {
    let args = ([uintptr; 4]) { (s as uintptr), ((rsa as unsafe::Pointer) as uintptr), ((addrlen as unsafe::Pointer) as uintptr), (flags as uintptr) }
    let (fd, _, err) = syscall(SYS_SOCKETCALL, NET_ACCEPT4, (((&args) as unsafe::Pointer) as uintptr), 0)
    if err != 0 {
        return (0, err)
    }
    return ((fd as integer), nil)
}

function getsockname_1(s: integer, rsa: &RawSockaddrAny, addrlen: &Socklen) -> Error {
    let args = ([uintptr; 3]) { (s as uintptr), ((rsa as unsafe::Pointer) as uintptr), ((addrlen as unsafe::Pointer) as uintptr) }
    let (_, _, err) = raw_syscall(SYS_SOCKETCALL, NET_GET_SOCK_NAME, (((&args) as unsafe::Pointer) as uintptr), 0)
    if err != 0 {
        return err
    }
    return nil
}

function getpeername_1(s: integer, rsa: &RawSockaddrAny, addrlen: &Socklen) -> Error {
    let args = ([uintptr; 3]) { (s as uintptr), ((rsa as unsafe::Pointer) as uintptr), ((addrlen as unsafe::Pointer) as uintptr) }
    let (_, _, err) = raw_syscall(SYS_SOCKETCALL, NET_GET_PEER_NAME, (((&args) as unsafe::Pointer) as uintptr), 0)
    if err != 0 {
        return err
    }
    return nil
}

function socketpair_1(domain: integer, typ: integer, flags: integer, fd: &[int32; 2]) -> Error {
    let args = ([uintptr; 4]) { (domain as uintptr), (typ as uintptr), (flags as uintptr), ((fd as unsafe::Pointer) as uintptr) }
    let (_, _, err) = raw_syscall(SYS_SOCKETCALL, NET_SOCKET_PAIR, (((&args) as unsafe::Pointer) as uintptr), 0)
    if err != 0 {
        return err
    }
    return nil
}

function bind_1(s: integer, addr: unsafe::Pointer, addrlen: Socklen) -> Error {
    let args = ([uintptr; 3]) { (s as uintptr), (addr as uintptr), (addrlen as uintptr) }
    let (_, _, err) = syscall(SYS_SOCKETCALL, NET_BIND, (((&args) as unsafe::Pointer) as uintptr), 0)
    if err != 0 {
        return err
    }
    return nil
}

function connect_1(s: integer, addr: unsafe::Pointer, addrlen: Socklen) -> Error {
    let args = ([uintptr; 3]) { (s as uintptr), (addr as uintptr), (addrlen as uintptr) }
    let (_, _, err) = syscall(SYS_SOCKETCALL, NET_CONNECT, (((&args) as unsafe::Pointer) as uintptr), 0)
    if err != 0 {
        return err
    }
    return nil
}

function socket_1(domain: integer, typ: integer, proto: integer) -> (integer, Error) {
    let args = ([uintptr; 3]) { (domain as uintptr), (typ as uintptr), (proto as uintptr) }
    let (fd, _, err) = raw_syscall(SYS_SOCKETCALL, NET_SOCKET, (((&args) as unsafe::Pointer) as uintptr), 0)
    if err != 0 {
        return (0, err)
    }
    return ((fd as integer), nil)
}

function getsockopt(s: integer, level: integer, name: integer, val: unsafe::Pointer, vallen: &Socklen) -> Error {
    let args = ([uintptr; 5]) { (s as uintptr), (level as uintptr), (name as uintptr), (val as uintptr), ((vallen as unsafe::Pointer) as uintptr) }
    let (_, _, err) = syscall(SYS_SOCKETCALL, NET_GET_SOCK_OPT, (((&args) as unsafe::Pointer) as uintptr), 0)
    if err != 0 {
        return err
    }
    return nil
}

function setsockopt(s: integer, level: integer, name: integer, val: unsafe::Pointer, vallen: uintptr) -> Error {
    let args = ([uintptr; 5]) { (s as uintptr), (level as uintptr), (name as uintptr), (val as uintptr), vallen }
    let (_, _, err) = syscall(SYS_SOCKETCALL, NET_SET_SOCK_OPT, (((&args) as unsafe::Pointer) as uintptr), 0)
    if err != 0 {
        return err
    }
    return nil
}

function recvfrom_1(s: integer, p: [byte], flags: integer, from: &RawSockaddrAny, fromlen: &Socklen) -> (integer, Error) {
    let mutable base: uintptr = 0
    if p.length() > 0 {
        base = (((&p[0]) as unsafe::Pointer) as uintptr)
    }
    let args = ([uintptr; 6]) { (s as uintptr), base, (p.length() as uintptr), (flags as uintptr), ((from as unsafe::Pointer) as uintptr), ((fromlen as unsafe::Pointer) as uintptr) }
    let (n, _, err) = syscall(SYS_SOCKETCALL, NET_RECV_FROM, (((&args) as unsafe::Pointer) as uintptr), 0)
    if err != 0 {
        return (0, err)
    }
    return ((n as integer), nil)
}

function sendto_1(s: integer, p: [byte], flags: integer, to: unsafe::Pointer, addrlen: Socklen) -> Error {
    let mutable base: uintptr = 0
    if p.length() > 0 {
        base = (((&p[0]) as unsafe::Pointer) as uintptr)
    }
    let args = ([uintptr; 6]) { (s as uintptr), base, (p.length() as uintptr), (flags as uintptr), (to as uintptr), (addrlen as uintptr) }
    let (_, _, err) = syscall(SYS_SOCKETCALL, NET_SEND_TO, (((&args) as unsafe::Pointer) as uintptr), 0)
    if err != 0 {
        return err
    }
    return nil
}

function recvmsg_1(s: integer, msg: &Msghdr, flags: integer) -> (integer, Error) {
    let args = ([uintptr; 3]) { (s as uintptr), ((msg as unsafe::Pointer) as uintptr), (flags as uintptr) }
    let (n, _, err) = syscall(SYS_SOCKETCALL, NET_RECV_MSG, (((&args) as unsafe::Pointer) as uintptr), 0)
    if err != 0 {
        return (0, err)
    }
    return ((n as integer), nil)
}

function sendmsg_1(s: integer, msg: &Msghdr, flags: integer) -> (integer, Error) {
    let args = ([uintptr; 3]) { (s as uintptr), ((msg as unsafe::Pointer) as uintptr), (flags as uintptr) }
    let (n, _, err) = syscall(SYS_SOCKETCALL, NET_SEND_MSG, (((&args) as unsafe::Pointer) as uintptr), 0)
    if err != 0 {
        return (0, err)
    }
    return ((n as integer), nil)
}

export function listen(s: integer, n: integer) -> Error {
    let args = ([uintptr; 2]) { (s as uintptr), (n as uintptr) }
    let (_, _, err) = syscall(SYS_SOCKETCALL, NET_LISTEN, (((&args) as unsafe::Pointer) as uintptr), 0)
    if err != 0 {
        return err
    }
    return nil
}

export function shutdown(s: integer, how: integer) -> Error {
    let args = ([uintptr; 2]) { (s as uintptr), (how as uintptr) }
    let (_, _, err) = syscall(SYS_SOCKETCALL, NET_SHUTDOWN, (((&args) as unsafe::Pointer) as uintptr), 0)
    if err != 0 {
        return err
    }
    return nil
}

export function kexec_file_load(kernel_fd: integer, initrd_fd: integer, cmdline: string, flags: integer) -> Error {
    let mutable cmdline_len = cmdline.length()
    if cmdline_len > 0 {
        cmdline_len += 1
    }
    return kexec_file_load_1(kernel_fd, initrd_fd, cmdline_len, cmdline, flags)
}
