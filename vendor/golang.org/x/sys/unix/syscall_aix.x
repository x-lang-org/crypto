// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build aix

// Aix system calls.
// This file is compiled as ordinary Go code,
// but it is also input to mksyscall,
// which parses the //sys lines and generates system call stubs.
// Note that sometimes we use a lowercase //sys name and
// wrap it in our own nicer implementation.

module unix

import unsafe

export function access(path: string, mode: uint32) -> Error {
    return faccessat_2(AT_FDCWD, path, mode, 0)
}

export function chmod(path: string, mode: uint32) -> Error {
    return fchmodat_2(AT_FDCWD, path, mode, 0)
}

export function chown(path: string, uid: integer, gid: integer) -> Error {
    return fchownat_1(AT_FDCWD, path, uid, gid, 0)
}

export function creat(path: string, mode: uint32) -> (integer, Error) {
    return open(path, O_CREAT | O_WRONLY | O_TRUNC, mode)
}

export function utimes(path: string, tv: [Timeval]) -> Error {
    if tv.length() != 2 {
        return EINVAL
    }
    return utimes_1(path, (((&tv[0]) as unsafe::Pointer) as (&[Timeval; 2])))
}

export function utimes_nano_1(path: string, ts: [Timespec]) -> Error {
    if ts.length() != 2 {
        return EINVAL
    }
    return utimensat_1(AT_FDCWD, path, (((&ts[0]) as unsafe::Pointer) as (&[Timespec; 2])), 0)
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

function (mutable sa: &SockaddrInet4).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    if (sa.port < 0) or (sa.port > 0xFFFF) {
        return (nil, 0, EINVAL)
    }
    sa.raw.family = AF_INET
    let mutable p = (((&sa.raw.port) as unsafe::Pointer) as (&[byte; 2]))
    p[0] = ((sa.port >> 8) as byte)
    p[1] = (sa.port as byte)
    sa.raw.addr = sa.addr
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_INET4, nil)
}

function (mutable sa: &SockaddrInet6).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    if (sa.port < 0) or (sa.port > 0xFFFF) {
        return (nil, 0, EINVAL)
    }
    sa.raw.family = AF_INET6
    let mutable p = (((&sa.raw.port) as unsafe::Pointer) as (&[byte; 2]))
    p[0] = ((sa.port >> 8) as byte)
    p[1] = (sa.port as byte)
    sa.raw.scope_id = sa.zone_id
    sa.raw.addr = sa.addr
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_INET6, nil)
}

function (mutable sa: &SockaddrUnix).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    let name = sa.name
    let n = name.length()
    if n > sa.raw.path.length() {
        return (nil, 0, EINVAL)
    }
    if (n == sa.raw.path.length()) and (name[0] != '@') {
        return (nil, 0, EINVAL)
    }
    sa.raw.family = AF_UNIX
    {
        let mutable i = 0
        while i < n {
            sa.raw.path[i] = (name[i] as uint8)
            i += 1
        }
    }
    let mutable sl = (2 as Socklen)
    if n > 0 {
        sl += (n as Socklen) + 1
    }
    if (sa.raw.path[0] == '@') or ((sa.raw.path[0] == 0) and (sl > 3)) {
        sa.raw.path[0] = 0
        sl -= 1
    }
    return (((&sa.raw) as unsafe::Pointer), sl, nil)
}

export function getsockname(fd: integer) -> (Sockaddr, Error) {
    let mutable err: Error = nil
    _ = err
    let rsa: RawSockaddrAny = RawSockaddrAny {}
    let len_1: Socklen = SIZEOF_SOCKADDR_ANY
    {
        err = getsockname_1(fd, &rsa, &len_1)
        if err != nil {
            return (nil, err)
        }
    }
    return any_to_sockaddr(fd, &rsa)
}

export const IMPLEMENTS_GETWD = true

export function getwd() -> (string, Error) {
    {
        let mutable len_1 = (4096 as uint64)
        loop {
            let b = ([byte])::with_length(len_1)
            let err_1 = getcwd_1(b)
            if err_1 == nil {
                let mutable i = 0
                while b[i] != 0 {
                    i += 1
                }
                return ((b[0..<i] as string), nil)
            }
            if err_1 != ERANGE {
                return ("", err_1)
            }
            len_1 *= 2
        }
    }
}

export function getcwd(buf: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    err = getcwd_1(buf)
    if err == nil {
        let mutable i = 0
        while buf[i] != 0 {
            i += 1
        }
        n = i + 1
    }
    return (n, err)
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
    if nfd == -1 {
        return (nfd, sa, err)
    }
    (sa, err) = any_to_sockaddr(fd, &rsa)
    if err != nil {
        close(nfd)
        nfd = 0
    }
    return (nfd, sa, err)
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
        if n == -1 {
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

function any_to_sockaddr(fd: integer, rsa: &RawSockaddrAny) -> (Sockaddr, Error) {
    when rsa.addr.family is {
        AF_UNIX => {
            let pp = ((rsa as unsafe::Pointer) as (&RawSockaddrUnix))
            let mutable sa = &SockaddrUnix {}
            let mutable n = SIZEOF_SOCKADDR_UNIX - 3
            {
                let mutable i = 0
                while i < n {
                    if pp.path[i] == 0 {
                        n = i
                        break
                    }
                    i += 1
                }
            }
            sa.name = (unsafe::slice((((&pp.path[0]) as unsafe::Pointer) as (&byte)), n) as string)
            return (sa, nil)
        }
        AF_INET => {
            let pp_1 = ((rsa as unsafe::Pointer) as (&RawSockaddrInet4))
            let mutable sa_1 = &SockaddrInet4 {}
            let p = (((&pp_1.port) as unsafe::Pointer) as (&[byte; 2]))
            sa_1.port = ((p[0] as integer) << 8) + (p[1] as integer)
            sa_1.addr = pp_1.addr
            return (sa_1, nil)
        }
        AF_INET6 => {
            let pp_2 = ((rsa as unsafe::Pointer) as (&RawSockaddrInet6))
            let mutable sa_2 = &SockaddrInet6 {}
            let p_1 = (((&pp_2.port) as unsafe::Pointer) as (&[byte; 2]))
            sa_2.port = ((p_1[0] as integer) << 8) + (p_1[1] as integer)
            sa_2.zone_id = pp_2.scope_id
            sa_2.addr = pp_2.addr
            return (sa_2, nil)
        }
    }
    return (nil, EAFNOSUPPORT)
}

export function gettimeofday(tv: &Timeval) -> Error {
    let mutable err: Error = nil
    _ = err
    err = gettimeofday_1(tv, nil)
    return err
}

export function sendfile(outfd: integer, infd: integer, offset: &int64, count: integer) -> (integer, Error) {
    if RACEENABLED {
        race_release_merge(((&io_sync) as unsafe::Pointer))
    }
    return sendfile_1(outfd, infd, offset, count)
}

// TODO
function sendfile_1(outfd: integer, infd: integer, offset: &int64, count: integer) -> (integer, Error) {
    return (-1, ENOSYS)
}

function dirent_ino(buf: [byte]) -> (uint64, boolean) {
    return read_int(buf, unsafe::offsetof(Dirent {}.ino), unsafe::sizeof(Dirent {}.ino))
}

function dirent_reclen(buf: [byte]) -> (uint64, boolean) {
    return read_int(buf, unsafe::offsetof(Dirent {}.reclen), unsafe::sizeof(Dirent {}.reclen))
}

function dirent_namlen(buf: [byte]) -> (uint64, boolean) {
    let (reclen, ok) = dirent_reclen(buf)
    if not ok {
        return (0, false)
    }
    return (reclen - (unsafe::offsetof(Dirent {}.name) as uint64), true)
}

export function getdents(fd: integer, buf: [byte]) -> (integer, Error) {
    return getdirent(fd, buf)
}

export function wait4_2(pid: integer, wstatus: &WaitStatus, options: integer, rusage: &Rusage) -> (integer, Error) {
    let mutable wpid: integer = 0
    _ = wpid
    let mutable err: Error = nil
    _ = err
    let status: C_int = 0
    let mutable r: Pid_t = 0
    err = ERESTART
    while err == ERESTART {
        (r, err) = wait4_1((pid as Pid_t), &status, options, rusage)
    }
    wpid = (r as integer)
    if wstatus != nil {
        *wstatus = (status as WaitStatus)
    }
    return (wpid, err)
}

export type WaitStatus = uint32

export function (w: WaitStatus).stopped() -> boolean {
    return (w & 0x40) != 0
}

export function (w: WaitStatus).stop_signal() -> Signal {
    if not w.stopped() {
        return -1
    }
    return ((w >> 8) as Signal) & 0xFF
}

export function (w: WaitStatus).exited() -> boolean {
    return (w & 0xFF) == 0
}

export function (w: WaitStatus).exit_status() -> integer {
    if not w.exited() {
        return -1
    }
    return (((w >> 8) & 0xFF) as integer)
}

export function (w: WaitStatus).signaled() -> boolean {
    return ((w & 0x40) == 0) and ((w & 0xFF) != 0)
}

export function (w: WaitStatus).signal() -> Signal {
    if not w.signaled() {
        return -1
    }
    return ((w >> 16) as Signal) & 0xFF
}

export function (w: WaitStatus).continued() -> boolean {
    return (w & 0x01000000) != 0
}

export function (w: WaitStatus).core_dump() -> boolean {
    return (w & 0x80) == 0x80
}

export function (w: WaitStatus).trap_cause() -> integer {
    return -1
}

export function fsync(fd: integer) -> Error {
    return fsync_range(fd, O_SYNC, 0, 0)
}

export function pipe(mutable p: [integer]) -> Error {
    let mutable err: Error = nil
    _ = err
    if p.length() != 2 {
        return EINVAL
    }
    let pp: [C_int; 2] = ([C_int; 2])::zero()
    err = pipe_1(&pp)
    if err == nil {
        p[0] = (pp[0] as integer)
        p[1] = (pp[1] as integer)
    }
    return err
}

export function poll(fds: [PollFd], timeout: integer) -> (integer, Error) {
    if fds.length() == 0 {
        return poll_1(nil, 0, timeout)
    }
    return poll_1(&fds[0], fds.length(), timeout)
}

export function unmount_1(target: string, flags: integer) -> Error {
    if flags != 0 {
        return ENOSYS
    }
    return umount(target)
}
