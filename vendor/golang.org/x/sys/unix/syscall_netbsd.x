// Copyright 2009,2010 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// NetBSD system calls.
// This file is compiled as ordinary Go code,
// but it is also input to mksyscall,
// which parses the //sys lines and generates system call stubs.
// Note that sometimes we use a lowercase //sys name and wrap
// it in our own nicer implementation, either here or in
// syscall_bsd.go or syscall_unix.go.

module unix

import syscall as syscall_pkg
import unsafe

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
    raw: RawSockaddrDatalink,
}

function any_to_sockaddr_goos(fd: integer, rsa: &RawSockaddrAny) -> (Sockaddr, Error) {
    return (nil, EAFNOSUPPORT)
}

export extern function syscall9(trap: uintptr, a1: uintptr, a2: uintptr, a3: uintptr, a4: uintptr, a5: uintptr, a6: uintptr, a7: uintptr, a8: uintptr, a9: uintptr) -> (uintptr, uintptr, syscall_pkg::Errno)

function sysctl_nodes(mutable mib: [C_int]) -> ([Sysctlnode], Error) {
    let mutable nodes: [Sysctlnode] = nil
    _ = nodes
    let mutable err: Error = nil
    _ = err
    let olen: uintptr = 0
    mib = mib.appending(CTL_QUERY)
    let qnode = Sysctlnode { flags: SYSCTL_VERS1 }
    let qp = (((&qnode) as unsafe::Pointer) as (&byte))
    let sz = unsafe::sizeof(qnode)
    {
        err = sysctl_1(mib, nil, &olen, qp, sz)
        if err != nil {
            return (nil, err)
        }
    }
    nodes = ([Sysctlnode])::with_length(olen / sz)
    let np = (((&nodes[0]) as unsafe::Pointer) as (&byte))
    {
        err = sysctl_1(mib, np, &olen, qp, sz)
        if err != nil {
            return (nil, err)
        }
    }
    return (nodes, nil)
}

function nametomib(name: string) -> ([C_int], Error) {
    let mutable mib: [C_int] = nil
    _ = mib
    let mutable parts: [string] = nil
    let mutable last = 0
    {
        let mutable i = 0
        while i < name.length() {
            if name[i] == '.' {
                parts = parts.appending(name[last..<i])
                last = i + 1
            }
            i += 1
        }
    }
    parts = parts.appending(name[last..])
    for (partno, part) in parts {
        let (nodes, err_1) = sysctl_nodes(mib)
        if err_1 != nil {
            return (nil, err_1)
        }
        for node in nodes {
            let mutable n = ([byte])::with_length(0)
            for i_1 in 0..<node.name.length() {
                if node.name[i_1] != 0 {
                    n = n.appending((node.name[i_1] as byte))
                }
            }
            if (n as string) == part {
                mib = mib.appending((node.num as C_int))
                break
            }
        }
        if mib.length() != (partno + 1) {
            return (nil, EINVAL)
        }
    }
    return (mib, nil)
}

function dirent_ino(buf: [byte]) -> (uint64, boolean) {
    return read_int(buf, unsafe::offsetof(Dirent {}.fileno), unsafe::sizeof(Dirent {}.fileno))
}

function dirent_reclen(buf: [byte]) -> (uint64, boolean) {
    return read_int(buf, unsafe::offsetof(Dirent {}.reclen), unsafe::sizeof(Dirent {}.reclen))
}

function dirent_namlen(buf: [byte]) -> (uint64, boolean) {
    return read_int(buf, unsafe::offsetof(Dirent {}.namlen), unsafe::sizeof(Dirent {}.namlen))
}

export function sysctl_uvmexp(name: string) -> (&Uvmexp, Error) {
    let (mib, err) = sysctlmib(name)
    if err != nil {
        return (nil, err)
    }
    let n = (SIZEOF_UVMEXP as uintptr)
    let u: Uvmexp = Uvmexp {}
    {
        let err_1 = sysctl_1(mib, (((&u) as unsafe::Pointer) as (&byte)), &n, nil, 0)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    return (&u, nil)
}

export function pipe(p: [integer]) -> Error {
    return pipe2_2(p, 0)
}

export function pipe2_2(mutable p: [integer], flags: integer) -> Error {
    if p.length() != 2 {
        return EINVAL
    }
    let pp: [C_int; 2] = ([C_int; 2])::zero()
    let err = pipe2_1(&pp, flags)
    if err == nil {
        p[0] = (pp[0] as integer)
        p[1] = (pp[1] as integer)
    }
    return err
}

export function getdirentries(fd: integer, buf: [byte], basep: &uintptr) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    (n, err) = getdents(fd, buf)
    if (err != nil) or (basep == nil) {
        return (n, err)
    }
    let mutable off: int64 = 0
    (off, err) = seek(fd, 0, 1)
    if err != nil {
        *basep = ~(0 as uintptr)
        return (n, err)
    }
    *basep = (off as uintptr)
    if unsafe::sizeof(*basep) == 8 {
        return (n, err)
    }
    if (off >> 32) != 0 {
        err = EIO
    }
    return (n, err)
}

// TODO
function sendfile_1(outfd: integer, infd: integer, offset: &int64, count: integer) -> (integer, Error) {
    return (-1, ENOSYS)
}

export function ioctl_get_ptmget(fd: integer, req: uint) -> (&Ptmget, Error) {
    let value: Ptmget = Ptmget {}
    let err = ioctl_ptr(fd, req, ((&value) as unsafe::Pointer))
    return (&value, err)
}

export function uname(mutable uname_1: &Utsname) -> Error {
    let mutable mib = ([C_int]) { CTL_KERN, KERN_OSTYPE }
    let mutable n = unsafe::sizeof(uname_1.sysname)
    {
        let err = sysctl_1(mib, &uname_1.sysname[0], &n, nil, 0)
        if err != nil {
            return err
        }
    }
    mib = ([C_int]) { CTL_KERN, KERN_HOSTNAME }
    n = unsafe::sizeof(uname_1.nodename)
    {
        let err_1 = sysctl_1(mib, &uname_1.nodename[0], &n, nil, 0)
        if err_1 != nil {
            return err_1
        }
    }
    mib = ([C_int]) { CTL_KERN, KERN_OSRELEASE }
    n = unsafe::sizeof(uname_1.release)
    {
        let err_2 = sysctl_1(mib, &uname_1.release[0], &n, nil, 0)
        if err_2 != nil {
            return err_2
        }
    }
    mib = ([C_int]) { CTL_KERN, KERN_VERSION }
    n = unsafe::sizeof(uname_1.version)
    {
        let err_3 = sysctl_1(mib, &uname_1.version[0], &n, nil, 0)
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
        let err_4 = sysctl_1(mib, &uname_1.machine[0], &n, nil, 0)
        if err_4 != nil {
            return err_4
        }
    }
    return nil
}

export function sendfile(outfd: integer, infd: integer, offset: &int64, count: integer) -> (integer, Error) {
    if RACEENABLED {
        race_release_merge(((&io_sync) as unsafe::Pointer))
    }
    return sendfile_1(outfd, infd, offset, count)
}

export function fstatvfs(fd: integer, buf: &Statvfs_t) -> Error {
    return fstatvfs1(fd, buf, ST_WAIT)
}

export function statvfs(path: string, buf: &Statvfs_t) -> Error {
    return statvfs1(path, buf, ST_WAIT)
}

export function getvfsstat(buf: [Statvfs_t], flags: integer) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let mutable p0: unsafe::Pointer = nil
    let mutable bufsize: uintptr = 0
    if buf.length() > 0 {
        p0 = ((&buf[0]) as unsafe::Pointer)
        bufsize = unsafe::sizeof(Statvfs_t {}) * (buf.length() as uintptr)
    }
    let (r0, _, e1) = syscall(SYS_GETVFSSTAT, (p0 as uintptr), bufsize, (flags as uintptr))
    n = (r0 as integer)
    if e1 != 0 {
        err = e1
    }
    return (n, err)
}

const MREMAP_FIXED_1 = MAP_FIXED
const MREMAP_DONTUNMAP_1 = 0
const MREMAP_MAYMOVE_1 = 0

function mremap_1(oldaddr: uintptr, oldlength: uintptr, newlength: uintptr, flags: integer, newaddr: uintptr) -> (uintptr, Error) {
    return mremap_net_bsd(oldaddr, oldlength, newaddr, newlength, flags)
}
