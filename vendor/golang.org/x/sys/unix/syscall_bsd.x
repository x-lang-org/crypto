// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build darwin || dragonfly || freebsd || netbsd || openbsd

// BSD system call wrappers shared by *BSD based systems
// including OS X (Darwin) and FreeBSD.  Like the other
// syscall_*.go files it is compiled as Go code but also
// used as input to mksyscall which parses the //sys
// lines and generates system call stubs.

module unix

import runtime
import syscall as syscall_pkg
import unsafe

export const IMPLEMENTS_GETWD = true

export function getwd() -> (string, Error) {
    let buf: [byte; PATH_MAX] = ([byte; PATH_MAX])::zero()
    let (_, err) = getcwd(buf[0..])
    if err != nil {
        return ("", err)
    }
    let n = clen(buf[..])
    if n < 1 {
        return ("", EINVAL)
    }
    return ((buf[..<n] as string), nil)
}

export function getgroups() -> ([integer], Error) {
    let mutable gids: [integer] = nil
    _ = gids
    let mutable err: Error = nil
    _ = err
    let (mutable n, _tmp) = getgroups_1(0, nil)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    if n == 0 {
        return (nil, nil)
    }
    if (n < 0) or (n > 1000) {
        return (nil, EINVAL)
    }
    let a = ([Gid_t])::with_length(n)
    (n, err) = getgroups_1(n, &a[0])
    if err != nil {
        return (nil, err)
    }
    gids = ([integer])::with_length(n)
    for (i, v) in a[0..<n] {
        gids[i] = (v as integer)
    }
    return (gids, err)
}

export function setgroups(gids: [integer]) -> Error {
    if gids.length() == 0 {
        return setgroups_1(0, nil)
    }
    let mutable a = ([Gid_t])::with_length(gids.length())
    for (i, v) in gids {
        a[i] = (v as Gid_t)
    }
    return setgroups_1(a.length(), &a[0])
}

export type WaitStatus = uint32

const MASK = 0x7F
const CORE = 0x80
const SHIFT = 8
const EXITED = 0
const KILLED = 9
const STOPPED = 0x7F

export function (w: WaitStatus).exited() -> boolean {
    return (w & MASK) == EXITED
}

export function (w: WaitStatus).exit_status() -> integer {
    if (w & MASK) != EXITED {
        return -1
    }
    return ((w >> SHIFT) as integer)
}

export function (w: WaitStatus).signaled() -> boolean {
    return ((w & MASK) != STOPPED) and ((w & MASK) != 0)
}

export function (w: WaitStatus).signal() -> syscall_pkg::Signal {
    let sig = ((w & MASK) as syscall_pkg::Signal)
    if (sig == STOPPED) or (sig == 0) {
        return -1
    }
    return sig
}

export function (w: WaitStatus).core_dump() -> boolean {
    return w.signaled() and ((w & CORE) != 0)
}

export function (w: WaitStatus).stopped() -> boolean {
    return ((w & MASK) == STOPPED) and (((w >> SHIFT) as syscall_pkg::Signal) != SIGSTOP)
}

export function (w: WaitStatus).killed() -> boolean {
    return ((w & MASK) == KILLED) and (((w >> SHIFT) as syscall_pkg::Signal) != SIGKILL)
}

export function (w: WaitStatus).continued() -> boolean {
    return ((w & MASK) == STOPPED) and (((w >> SHIFT) as syscall_pkg::Signal) == SIGSTOP)
}

export function (w: WaitStatus).stop_signal() -> syscall_pkg::Signal {
    if not w.stopped() {
        return -1
    }
    return ((w >> SHIFT) as syscall_pkg::Signal) & 0xFF
}

export function (w: WaitStatus).trap_cause() -> integer {
    return -1
}

export function wait4_2(pid: integer, wstatus: &WaitStatus, options: integer, rusage: &Rusage) -> (integer, Error) {
    let mutable wpid: integer = 0
    _ = wpid
    let mutable err: Error = nil
    _ = err
    let status: C_int = 0
    (wpid, err) = wait4_1(pid, &status, options, rusage)
    if wstatus != nil {
        *wstatus = (status as WaitStatus)
    }
    return (wpid, err)
}

function (mutable sa: &SockaddrInet4).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    if (sa.port < 0) or (sa.port > 0xFFFF) {
        return (nil, 0, EINVAL)
    }
    sa.raw.len = SIZEOF_SOCKADDR_INET4
    sa.raw.family = AF_INET
    let mutable p = (((&sa.raw.port) as unsafe::Pointer) as (&[byte; 2]))
    p[0] = ((sa.port >> 8) as byte)
    p[1] = (sa.port as byte)
    sa.raw.addr = sa.addr
    return (((&sa.raw) as unsafe::Pointer), (sa.raw.len as Socklen), nil)
}

function (mutable sa: &SockaddrInet6).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    if (sa.port < 0) or (sa.port > 0xFFFF) {
        return (nil, 0, EINVAL)
    }
    sa.raw.len = SIZEOF_SOCKADDR_INET6
    sa.raw.family = AF_INET6
    let mutable p = (((&sa.raw.port) as unsafe::Pointer) as (&[byte; 2]))
    p[0] = ((sa.port >> 8) as byte)
    p[1] = (sa.port as byte)
    sa.raw.scope_id = sa.zone_id
    sa.raw.addr = sa.addr
    return (((&sa.raw) as unsafe::Pointer), (sa.raw.len as Socklen), nil)
}

function (mutable sa: &SockaddrUnix).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    let name = sa.name
    let n = name.length()
    if (n >= sa.raw.path.length()) or (n == 0) {
        return (nil, 0, EINVAL)
    }
    sa.raw.len = ((3 + n) as byte)
    sa.raw.family = AF_UNIX
    for i in 0..<n {
        sa.raw.path[i] = (name[i] as int8)
    }
    return (((&sa.raw) as unsafe::Pointer), (sa.raw.len as Socklen), nil)
}

function (mutable sa: &SockaddrDatalink).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    if sa.index == 0 {
        return (nil, 0, EINVAL)
    }
    sa.raw.len = sa.len
    sa.raw.family = AF_LINK
    sa.raw.index = sa.index
    sa.raw.type = sa.type
    sa.raw.nlen = sa.nlen
    sa.raw.alen = sa.alen
    sa.raw.slen = sa.slen
    sa.raw.data = sa.data
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_DATALINK, nil)
}

function any_to_sockaddr(fd: integer, rsa: &RawSockaddrAny) -> (Sockaddr, Error) {
    when rsa.addr.family is {
        AF_LINK => {
            let pp = ((rsa as unsafe::Pointer) as (&RawSockaddrDatalink))
            let mutable sa = &SockaddrDatalink {}
            sa.len = pp.len
            sa.family = pp.family
            sa.index = pp.index
            sa.type = pp.type
            sa.nlen = pp.nlen
            sa.alen = pp.alen
            sa.slen = pp.slen
            sa.data = pp.data
            return (sa, nil)
        }
        AF_UNIX => {
            let pp_1 = ((rsa as unsafe::Pointer) as (&RawSockaddrUnix))
            if (pp_1.len < 2) or (pp_1.len > SIZEOF_SOCKADDR_UNIX) {
                return (nil, EINVAL)
            }
            let mutable sa_1 = &SockaddrUnix {}
            let mutable n = (pp_1.len as integer) - 2
            {
                let mutable i = 0
                while i < n {
                    if pp_1.path[i] == 0 {
                        n = i
                        break
                    }
                    i += 1
                }
            }
            sa_1.name = (unsafe::slice((((&pp_1.path[0]) as unsafe::Pointer) as (&byte)), n) as string)
            return (sa_1, nil)
        }
        AF_INET => {
            let pp_2 = ((rsa as unsafe::Pointer) as (&RawSockaddrInet4))
            let mutable sa_2 = &SockaddrInet4 {}
            let p = (((&pp_2.port) as unsafe::Pointer) as (&[byte; 2]))
            sa_2.port = ((p[0] as integer) << 8) + (p[1] as integer)
            sa_2.addr = pp_2.addr
            return (sa_2, nil)
        }
        AF_INET6 => {
            let pp_3 = ((rsa as unsafe::Pointer) as (&RawSockaddrInet6))
            let mutable sa_3 = &SockaddrInet6 {}
            let p_1 = (((&pp_3.port) as unsafe::Pointer) as (&[byte; 2]))
            sa_3.port = ((p_1[0] as integer) << 8) + (p_1[1] as integer)
            sa_3.zone_id = pp_3.scope_id
            sa_3.addr = pp_3.addr
            return (sa_3, nil)
        }
    }
    return any_to_sockaddr_goos(fd, rsa)
}

export function accept(fd: integer) -> (integer, Sockaddr, Error) {
    let mutable nfd: integer = 0
    _ = nfd
    let mutable sa: Sockaddr = nil
    _ = sa
    let mutable err: Error = nil
    _ = err
    let rsa: RawSockaddrAny = RawSockaddrAny {}
    let len_1: Socklen = SIZEOF_SOCKADDR_ANY
    (nfd, err) = accept_1(fd, &rsa, &len_1)
    if err != nil {
        return (nfd, sa, err)
    }
    if ((runtime::GOOS == "darwin") or (runtime::GOOS == "ios")) and (len_1 == 0) {
        close(nfd)
        return (0, nil, ECONNABORTED)
    }
    (sa, err) = any_to_sockaddr(fd, &rsa)
    if err != nil {
        close(nfd)
        nfd = 0
    }
    return (nfd, sa, err)
}

export function getsockname(fd: integer) -> (Sockaddr, Error) {
    let mutable err: Error = nil
    _ = err
    let mutable rsa: RawSockaddrAny = RawSockaddrAny {}
    let len_1: Socklen = SIZEOF_SOCKADDR_ANY
    {
        err = getsockname_1(fd, &rsa, &len_1)
        if err != nil {
            return (nil, err)
        }
    }
    if (runtime::GOOS == "dragonfly") and (rsa.addr.family == AF_UNSPEC) and (rsa.addr.len == 0) {
        rsa.addr.family = AF_UNIX
        rsa.addr.len = SIZEOF_SOCKADDR_UNIX
    }
    return any_to_sockaddr(fd, &rsa)
}

// GetsockoptString returns the string value of the socket option opt for the
// socket associated with fd at the given socket level.
export function getsockopt_string(fd: integer, level: integer, opt: integer) -> (string, Error) {
    let buf = ([byte])::with_length(256)
    let vallen = (buf.length() as Socklen)
    let err = getsockopt(fd, level, opt, ((&buf[0]) as unsafe::Pointer), &vallen)
    if err != nil {
        return ("", err)
    }
    return (byte_slice_to_string(buf[..<vallen]), nil)
}

function recvmsg_raw(fd: integer, mutable iov: [Iovec], oob: [byte], flags: integer, rsa: &RawSockaddrAny) -> (integer, integer, integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable oobn: integer = 0
    _ = oobn
    let mutable recvflags: integer = 0
    _ = recvflags
    let mutable err: Error = nil
    _ = err
    let mutable msg: Msghdr = Msghdr {}
    msg.name = ((rsa as unsafe::Pointer) as (&byte))
    msg.namelen = (SIZEOF_SOCKADDR_ANY as uint32)
    let dummy: byte = 0
    if oob.length() > 0 {
        if empty_iovecs(iov) {
            let mutable iova: [Iovec; 1] = ([Iovec; 1])::zero()
            iova[0].base = &dummy
            iova[0].set_len(1)
            iov = iova[..]
        }
        msg.control = (((&oob[0]) as unsafe::Pointer) as (&byte))
        msg.set_controllen(oob.length())
    }
    if iov.length() > 0 {
        msg.iov = &iov[0]
        msg.set_iovlen(iov.length())
    }
    {
        (n, err) = recvmsg_1(fd, &msg, flags)
        if err != nil {
            return (n, oobn, recvflags, err)
        }
    }
    oobn = (msg.controllen as integer)
    recvflags = (msg.flags as integer)
    return (n, oobn, recvflags, err)
}

function sendmsg_n_1(fd: integer, mutable iov: [Iovec], oob: [byte], ptr: unsafe::Pointer, salen: Socklen, flags: integer) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let mutable msg: Msghdr = Msghdr {}
    msg.name = ((ptr as unsafe::Pointer) as (&byte))
    msg.namelen = (salen as uint32)
    let dummy: byte = 0
    let mutable empty: boolean = false
    if oob.length() > 0 {
        empty = empty_iovecs(iov)
        if empty {
            let mutable iova: [Iovec; 1] = ([Iovec; 1])::zero()
            iova[0].base = &dummy
            iova[0].set_len(1)
            iov = iova[..]
        }
        msg.control = (((&oob[0]) as unsafe::Pointer) as (&byte))
        msg.set_controllen(oob.length())
    }
    if iov.length() > 0 {
        msg.iov = &iov[0]
        msg.set_iovlen(iov.length())
    }
    {
        (n, err) = sendmsg_1(fd, &msg, flags)
        if err != nil {
            return (0, err)
        }
    }
    if (oob.length() > 0) and empty {
        n = 0
    }
    return (n, nil)
}

export function kevent(kq: integer, changes: [Kevent_t], events: [Kevent_t], timeout: &Timespec) -> (integer, Error) {
    let mutable change: unsafe::Pointer = nil
    let mutable event: unsafe::Pointer = nil
    if changes.length() > 0 {
        change = ((&changes[0]) as unsafe::Pointer)
    }
    if events.length() > 0 {
        event = ((&events[0]) as unsafe::Pointer)
    }
    return kevent_1(kq, change, changes.length(), event, events.length(), timeout)
}

// sysctlmib translates name to mib number and appends any additional args.
function sysctlmib(name: string, args: [integer]...) -> ([C_int], Error) {
    let (mutable mib, err) = nametomib(name)
    if err != nil {
        return (nil, err)
    }
    for a in args {
        mib = mib.appending((a as C_int))
    }
    return (mib, nil)
}

export function sysctl(name: string) -> (string, Error) {
    return sysctl_args(name)
}

export function sysctl_args(name: string, args: [integer]...) -> (string, Error) {
    let (buf, err) = sysctl_raw(name, args...)
    if err != nil {
        return ("", err)
    }
    let mutable n = buf.length()
    if (n > 0) and (buf[n - 1] == '\x00') {
        n -= 1
    }
    return ((buf[0..<n] as string), nil)
}

export function sysctl_uint32(name: string) -> (uint32, Error) {
    return sysctl_uint32_args(name)
}

export function sysctl_uint32_args(name: string, args: [integer]...) -> (uint32, Error) {
    let (mib, err) = sysctlmib(name, args...)
    if err != nil {
        return (0, err)
    }
    let n = (4 as uintptr)
    let buf = ([byte])::with_length(4)
    {
        let err_1 = sysctl_1(mib, &buf[0], &n, nil, 0)
        if err_1 != nil {
            return (0, err_1)
        }
    }
    if n != 4 {
        return (0, EIO)
    }
    return (*(((&buf[0]) as unsafe::Pointer) as (&uint32)), nil)
}

export function sysctl_uint64(name: string, args: [integer]...) -> (uint64, Error) {
    let (mib, err) = sysctlmib(name, args...)
    if err != nil {
        return (0, err)
    }
    let n = (8 as uintptr)
    let buf = ([byte])::with_length(8)
    {
        let err_1 = sysctl_1(mib, &buf[0], &n, nil, 0)
        if err_1 != nil {
            return (0, err_1)
        }
    }
    if n != 8 {
        return (0, EIO)
    }
    return (*(((&buf[0]) as unsafe::Pointer) as (&uint64)), nil)
}

export function sysctl_raw(name: string, args: [integer]...) -> ([byte], Error) {
    let (mib, err) = sysctlmib(name, args...)
    if err != nil {
        return (nil, err)
    }
    let n = (0 as uintptr)
    {
        let err_1 = sysctl_1(mib, nil, &n, nil, 0)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    if n == 0 {
        return (nil, nil)
    }
    let buf = ([byte])::with_length(n)
    {
        let err_2 = sysctl_1(mib, &buf[0], &n, nil, 0)
        if err_2 != nil {
            return (nil, err_2)
        }
    }
    return (buf[..<n], nil)
}

export function sysctl_clockinfo(name: string) -> (&Clockinfo, Error) {
    let (mib, err) = sysctlmib(name)
    if err != nil {
        return (nil, err)
    }
    let n = (SIZEOF_CLOCKINFO as uintptr)
    let ci: Clockinfo = Clockinfo {}
    {
        let err_1 = sysctl_1(mib, (((&ci) as unsafe::Pointer) as (&byte)), &n, nil, 0)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    if n != SIZEOF_CLOCKINFO {
        return (nil, EIO)
    }
    return (&ci, nil)
}

export function sysctl_timeval(name: string) -> (&Timeval, Error) {
    let (mib, err) = sysctlmib(name)
    if err != nil {
        return (nil, err)
    }
    let tv: Timeval = Timeval {}
    let n = (unsafe::sizeof(tv) as uintptr)
    {
        let err_1 = sysctl_1(mib, (((&tv) as unsafe::Pointer) as (&byte)), &n, nil, 0)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    if n != unsafe::sizeof(tv) {
        return (nil, EIO)
    }
    return (&tv, nil)
}

export function utimes(path: string, tv: [Timeval]) -> Error {
    if tv == nil {
        return utimes_1(path, nil)
    }
    if tv.length() != 2 {
        return EINVAL
    }
    return utimes_1(path, (((&tv[0]) as unsafe::Pointer) as (&[Timeval; 2])))
}

export function utimes_nano_1(path: string, ts: [Timespec]) -> Error {
    if ts == nil {
        let err = utimensat_1(AT_FDCWD, path, nil, 0)
        if err != ENOSYS {
            return err
        }
        return utimes_1(path, nil)
    }
    if ts.length() != 2 {
        return EINVAL
    }
    let err_1 = utimensat_1(AT_FDCWD, path, (((&ts[0]) as unsafe::Pointer) as (&[Timespec; 2])), 0)
    if err_1 != ENOSYS {
        return err_1
    }
    let tv = ([Timeval; 2]) { nsec_to_timeval(timespec_to_nsec(ts[0])), nsec_to_timeval(timespec_to_nsec(ts[1])) }
    return utimes_1(path, (((&tv[0]) as unsafe::Pointer) as (&[Timeval; 2])))
}

export function utimes_nano_at_1(dirfd_1: integer, path: string, ts: [Timespec], flags: integer) -> Error {
    if ts == nil {
        return utimensat_1(dirfd_1, path, nil, flags)
    }
    if ts.length() != 2 {
        return EINVAL
    }
    return utimensat_1(dirfd_1, path, (((&ts[0]) as unsafe::Pointer) as (&[Timespec; 2])), flags)
}

export function futimes_2(fd: integer, tv: [Timeval]) -> Error {
    if tv == nil {
        return futimes_1(fd, nil)
    }
    if tv.length() != 2 {
        return EINVAL
    }
    return futimes_1(fd, (((&tv[0]) as unsafe::Pointer) as (&[Timeval; 2])))
}

export function poll(fds: [PollFd], timeout: integer) -> (integer, Error) {
    if fds.length() == 0 {
        return poll_1(nil, 0, timeout)
    }
    return poll_1(&fds[0], fds.length(), timeout)
}
