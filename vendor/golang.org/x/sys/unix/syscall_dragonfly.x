// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// DragonFly BSD system calls.
// This file is compiled as ordinary Go code,
// but it is also input to mksyscall,
// which parses the //sys lines and generates system call stubs.
// Note that sometimes we use a lowercase //sys name and wrap
// it in our own nicer implementation, either here or in
// syscall_bsd.go or syscall_unix.go.

module unix

import sync as sync_pkg
import unsafe

// See version list in https://github.com/DragonFlyBSD/DragonFlyBSD/blob/master/sys/sys/param.h
let mutable osreldate_once: sync_pkg::Once
let mutable osreldate: uint32

// First __DragonFly_version after September 2019 ABI changes
// http://lists.dragonflybsd.org/pipermail/users/2019-September/358280.html
const DRAGONFLY_ABI_CHANGE_VERSION = 500705

function supports_abi(ver: uint32) -> boolean {
    osreldate_once.do(function() {
        (osreldate, _) = sysctl_uint32("kern.osreldate")
    })
    return osreldate >= ver
}

// SockaddrDatalink implements the Sockaddr interface for AF_LINK type sockets.
export struct SockaddrDatalink {
    export len: uint8 `json:"Len" xml:"Len,xdefault"`,
    export family: uint8 `json:"Family" xml:"Family,xdefault"`,
    export index: uint16 `json:"Index" xml:"Index,xdefault"`,
    export type: uint8 `json:"Type" xml:"Type,xdefault"`,
    export nlen: uint8 `json:"Nlen" xml:"Nlen,xdefault"`,
    export alen: uint8 `json:"Alen" xml:"Alen,xdefault"`,
    export slen: uint8 `json:"Slen" xml:"Slen,xdefault"`,
    export data: [int8; 12] `json:"Data" xml:"Data,xdefault"`,
    export rcf: uint16 `json:"Rcf" xml:"Rcf,xdefault"`,
    export route: [uint16; 16] `json:"Route" xml:"Route,xdefault"`,
    raw: RawSockaddrDatalink,
}

function any_to_sockaddr_goos(fd: integer, rsa: &RawSockaddrAny) -> (Sockaddr, Error) {
    return (nil, EAFNOSUPPORT)
}

// Translate "kern.hostname" to []_C_int{0,1,2,3}.
function nametomib(name: string) -> ([C_int], Error) {
    let mutable mib: [C_int] = nil
    _ = mib
    let mutable err: Error = nil
    _ = err
    const SIZ = unsafe::sizeof(mib[0])
    let buf: [C_int; CTL_MAXNAME + 2] = ([C_int; CTL_MAXNAME + 2])::zero()
    let n = (CTL_MAXNAME as uintptr) * SIZ
    let p = (((&buf[0]) as unsafe::Pointer) as (&byte))
    let (bytes, _tmp) = byte_slice_from_string(name)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    {
        err = sysctl_1(([C_int]) { 0, 3 }, p, &n, &bytes[0], (name.length() as uintptr))
        if err != nil {
            return (nil, err)
        }
    }
    return (buf[0..<n / SIZ], nil)
}

function dirent_ino(buf: [byte]) -> (uint64, boolean) {
    return read_int(buf, unsafe::offsetof(Dirent {}.fileno), unsafe::sizeof(Dirent {}.fileno))
}

function dirent_reclen(buf: [byte]) -> (uint64, boolean) {
    let (namlen, ok) = dirent_namlen(buf)
    if not ok {
        return (0, false)
    }
    return ((16 + namlen + 1 + 7) & ~(7 as integer), true)
}

function dirent_namlen(buf: [byte]) -> (uint64, boolean) {
    return read_int(buf, unsafe::offsetof(Dirent {}.namlen), unsafe::sizeof(Dirent {}.namlen))
}

export function pipe(mutable p: [integer]) -> Error {
    let mutable err: Error = nil
    _ = err
    if p.length() != 2 {
        return EINVAL
    }
    let (r, w, _tmp) = pipe_1()
    err = _tmp
    if err == nil {
        (p[0], p[1]) = (r, w)
    }
    return err
}

export function pipe2_2(mutable p: [integer], flags: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    if p.length() != 2 {
        return EINVAL
    }
    let pp: [C_int; 2] = ([C_int; 2])::zero()
    let (r, w, _tmp) = pipe2_1(&pp, flags)
    err = _tmp
    if err == nil {
        (p[0], p[1]) = (r, w)
    }
    return err
}

function pread_1(fd: integer, p: [byte], offset: int64) -> (integer, Error) {
    return extpread(fd, p, 0, offset)
}

function pwrite_1(fd: integer, p: [byte], offset: int64) -> (integer, Error) {
    return extpwrite(fd, p, 0, offset)
}

export function accept4(fd: integer, flags: integer) -> (integer, Sockaddr, Error) {
    let mutable nfd: integer = 0
    _ = nfd
    let mutable sa: Sockaddr = nil
    _ = sa
    let mutable err: Error = nil
    _ = err
    let rsa: RawSockaddrAny = RawSockaddrAny {}
    let len_1: Socklen = SIZEOF_SOCKADDR_ANY
    (nfd, err) = accept4_2(fd, &rsa, &len_1, flags)
    if err != nil {
        return (nfd, sa, err)
    }
    if len_1 > SIZEOF_SOCKADDR_ANY {
        panic("RawSockaddrAny too small")
    }
    (sa, err) = any_to_sockaddr(fd, &rsa)
    if err != nil {
        close(nfd)
        nfd = 0
    }
    return (nfd, sa, err)
}

export function getfsstat(buf: [Statfs_t], flags: integer) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let mutable p0: unsafe::Pointer = nil
    let mutable bufsize: uintptr = 0
    if buf.length() > 0 {
        p0 = ((&buf[0]) as unsafe::Pointer)
        bufsize = unsafe::sizeof(Statfs_t {}) * (buf.length() as uintptr)
    }
    let (r0, _, e1) = syscall(SYS_GETFSSTAT, (p0 as uintptr), bufsize, (flags as uintptr))
    n = (r0 as integer)
    if e1 != 0 {
        err = e1
    }
    return (n, err)
}

function sysctl_uname(mib: [C_int], old: &byte, oldlen: &uintptr) -> Error {
    let mutable err = sysctl_1(mib, old, oldlen, nil, 0)
    if err != nil {
        if err == ENOMEM {
            err = nil
        }
    }
    return err
}

export function uname(mutable uname_1: &Utsname) -> Error {
    let mutable mib = ([C_int]) { CTL_KERN, KERN_OSTYPE }
    let mutable n = unsafe::sizeof(uname_1.sysname)
    {
        let err = sysctl_uname(mib, &uname_1.sysname[0], &n)
        if err != nil {
            return err
        }
    }
    uname_1.sysname[unsafe::sizeof(uname_1.sysname) - 1] = 0
    mib = ([C_int]) { CTL_KERN, KERN_HOSTNAME }
    n = unsafe::sizeof(uname_1.nodename)
    {
        let err_1 = sysctl_uname(mib, &uname_1.nodename[0], &n)
        if err_1 != nil {
            return err_1
        }
    }
    uname_1.nodename[unsafe::sizeof(uname_1.nodename) - 1] = 0
    mib = ([C_int]) { CTL_KERN, KERN_OSRELEASE }
    n = unsafe::sizeof(uname_1.release)
    {
        let err_2 = sysctl_uname(mib, &uname_1.release[0], &n)
        if err_2 != nil {
            return err_2
        }
    }
    uname_1.release[unsafe::sizeof(uname_1.release) - 1] = 0
    mib = ([C_int]) { CTL_KERN, KERN_VERSION }
    n = unsafe::sizeof(uname_1.version)
    {
        let err_3 = sysctl_uname(mib, &uname_1.version[0], &n)
        if err_3 != nil {
            return err_3
        }
    }
    for (i, b) in uname_1.version {
        if (b == '\n') or (b == '\t') {
            if i == (uname_1.version.length() - 1) {
                uname_1.version[i] = 0
            } else {
                uname_1.version[i] = ' '
            }
        }
    }
    mib = ([C_int]) { CTL_HW, HW_MACHINE }
    n = unsafe::sizeof(uname_1.machine)
    {
        let err_4 = sysctl_uname(mib, &uname_1.machine[0], &n)
        if err_4 != nil {
            return err_4
        }
    }
    uname_1.machine[unsafe::sizeof(uname_1.machine) - 1] = 0
    return nil
}

export function sendfile(outfd: integer, infd: integer, offset: &int64, count: integer) -> (integer, Error) {
    if RACEENABLED {
        race_release_merge(((&io_sync) as unsafe::Pointer))
    }
    return sendfile_1(outfd, infd, offset, count)
}

export function dup3_1(oldfd: integer, newfd: integer, flags: integer) -> Error {
    if (oldfd == newfd) or ((flags & ~(O_CLOEXEC as integer)) != 0) {
        return EINVAL
    }
    let mutable how = F_DUP2_FD
    if (flags & O_CLOEXEC) != 0 {
        how = F_DUP2_FD_CLOEXEC
    }
    let (_, err) = fcntl_1(oldfd, how, newfd)
    return err
}
