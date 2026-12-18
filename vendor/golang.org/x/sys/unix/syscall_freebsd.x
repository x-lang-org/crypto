// Copyright 2009,2010 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// FreeBSD system calls.
// This file is compiled as ordinary Go code,
// but it is also input to mksyscall,
// which parses the //sys lines and generates system call stubs.
// Note that sometimes we use a lowercase //sys name and wrap
// it in our own nicer implementation, either here or in
// syscall_bsd.go or syscall_unix.go.

module unix

import errors
import sync as sync_pkg
import unsafe

// See https://www.freebsd.org/doc/en_US.ISO8859-1/books/porters-handbook/versions.html.
let mutable osreldate_once: sync_pkg::Once
let mutable osreldate: uint32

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
    export data: [int8; 46] `json:"Data" xml:"Data,xdefault"`,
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
    return read_int(buf, unsafe::offsetof(Dirent {}.reclen), unsafe::sizeof(Dirent {}.reclen))
}

function dirent_namlen(buf: [byte]) -> (uint64, boolean) {
    return read_int(buf, unsafe::offsetof(Dirent {}.namlen), unsafe::sizeof(Dirent {}.namlen))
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

export function getsockopt_ip_mreqn(fd: integer, level: integer, opt: integer) -> (&IPMreqn, Error) {
    let value: IPMreqn = IPMreqn {}
    let vallen = (SIZEOF_IP_MREQN as Socklen)
    let errno = getsockopt(fd, level, opt, ((&value) as unsafe::Pointer), &vallen)
    return (&value, errno)
}

export function setsockopt_ip_mreqn(fd: integer, level: integer, opt: integer, mreq: &IPMreqn) -> Error {
    return setsockopt(fd, level, opt, (mreq as unsafe::Pointer), unsafe::sizeof(*mreq))
}

// GetsockoptXucred is a getsockopt wrapper that returns an Xucred struct.
// The usual level and opt are SOL_LOCAL and LOCAL_PEERCRED, respectively.
export function getsockopt_xucred(fd: integer, level: integer, opt: integer) -> (&Xucred, Error) {
    let x = &Xucred {}
    let vallen = (SIZEOF_XUCRED as Socklen)
    let err = getsockopt(fd, level, opt, (x as unsafe::Pointer), &vallen)
    return (x, err)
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

export function uname(mutable uname_1: &Utsname) -> Error {
    let mutable mib = ([C_int]) { CTL_KERN, KERN_OSTYPE }
    let mutable n = unsafe::sizeof(uname_1.sysname)
    {
        let err = sysctl_1(mib, &uname_1.sysname[0], &n, nil, 0)
        if (err != nil) and not errors::is(err, ENOMEM) {
            return err
        }
    }
    mib = ([C_int]) { CTL_KERN, KERN_HOSTNAME }
    n = unsafe::sizeof(uname_1.nodename)
    {
        let err_1 = sysctl_1(mib, &uname_1.nodename[0], &n, nil, 0)
        if (err_1 != nil) and not errors::is(err_1, ENOMEM) {
            return err_1
        }
    }
    mib = ([C_int]) { CTL_KERN, KERN_OSRELEASE }
    n = unsafe::sizeof(uname_1.release)
    {
        let err_2 = sysctl_1(mib, &uname_1.release[0], &n, nil, 0)
        if (err_2 != nil) and not errors::is(err_2, ENOMEM) {
            return err_2
        }
    }
    mib = ([C_int]) { CTL_KERN, KERN_VERSION }
    n = unsafe::sizeof(uname_1.version)
    {
        let err_3 = sysctl_1(mib, &uname_1.version[0], &n, nil, 0)
        if (err_3 != nil) and not errors::is(err_3, ENOMEM) {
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
        if (err_4 != nil) and not errors::is(err_4, ENOMEM) {
            return err_4
        }
    }
    return nil
}

export function stat(path: string, st: &Stat_t) -> Error {
    return fstatat(AT_FDCWD, path, st, 0)
}

export function lstat(path: string, st: &Stat_t) -> Error {
    return fstatat(AT_FDCWD, path, st, AT_SYMLINK_NOFOLLOW)
}

export function getdents(fd: integer, buf: [byte]) -> (integer, Error) {
    return getdirentries(fd, buf, nil)
}

export function getdirentries(fd: integer, buf: [byte], basep: &uintptr) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    if (basep == nil) or (unsafe::sizeof(*basep) == 8) {
        return getdirentries_1(fd, buf, ((basep as unsafe::Pointer) as (&uint64)))
    }
    let base: uint64 = ((*basep) as uint64)
    (n, err) = getdirentries_1(fd, buf, &base)
    *basep = (base as uintptr)
    if (base >> 32) != 0 {
        err = EIO
    }
    return (n, err)
}

export function mknod(path: string, mode: uint32, dev: uint64) -> Error {
    return mknodat_1(AT_FDCWD, path, mode, dev)
}

export function sendfile(outfd: integer, infd: integer, offset: &int64, count: integer) -> (integer, Error) {
    if RACEENABLED {
        race_release_merge(((&io_sync) as unsafe::Pointer))
    }
    return sendfile_1(outfd, infd, offset, count)
}

export function ptrace_attach(pid: integer) -> Error {
    return ptrace(PT_ATTACH, pid, 0, 0)
}

export function ptrace_cont(pid: integer, signal: integer) -> Error {
    return ptrace(PT_CONTINUE, pid, 1, signal)
}

export function ptrace_detach(pid: integer) -> Error {
    return ptrace(PT_DETACH, pid, 1, 0)
}

export function ptrace_get_fp_regs(pid: integer, fpregsout: &FpReg) -> Error {
    return ptrace_ptr(PT_GETFPREGS, pid, (fpregsout as unsafe::Pointer), 0)
}

export function ptrace_get_regs(pid: integer, regsout: &Reg) -> Error {
    return ptrace_ptr(PT_GETREGS, pid, (regsout as unsafe::Pointer), 0)
}

export function ptrace_io(req: integer, pid: integer, offs: uintptr, out: [byte], countin: integer) -> (integer, Error) {
    let mutable err: Error = nil
    _ = err
    let mutable io_desc = PtraceIoDesc { op: (req as int32), offs: offs }
    if countin > 0 {
        _ = out[..<countin]
        io_desc.addr = &out[0]
    } else if out != nil {
        io_desc.addr = (((&zero) as unsafe::Pointer) as (&byte))
    }
    io_desc.set_len(countin)
    err = ptrace_ptr(PT_IO, pid, ((&io_desc) as unsafe::Pointer), 0)
    return ((io_desc.len as integer), err)
}

export function ptrace_lwp_events(pid: integer, enable: integer) -> Error {
    return ptrace(PT_LWP_EVENTS, pid, 0, enable)
}

export function ptrace_lwp_info(pid: integer, info: &PtraceLwpInfoStruct) -> Error {
    return ptrace_ptr(PT_LWPINFO, pid, (info as unsafe::Pointer), (unsafe::sizeof(*info) as integer))
}

export function ptrace_peek_data(pid: integer, addr: uintptr, out: [byte]) -> (integer, Error) {
    return ptrace_io(PIOD_READ_D, pid, addr, out, SIZEOF_LONG)
}

export function ptrace_peek_text(pid: integer, addr: uintptr, out: [byte]) -> (integer, Error) {
    return ptrace_io(PIOD_READ_I, pid, addr, out, SIZEOF_LONG)
}

export function ptrace_poke_data(pid: integer, addr: uintptr, data: [byte]) -> (integer, Error) {
    return ptrace_io(PIOD_WRITE_D, pid, addr, data, SIZEOF_LONG)
}

export function ptrace_poke_text(pid: integer, addr: uintptr, data: [byte]) -> (integer, Error) {
    return ptrace_io(PIOD_WRITE_I, pid, addr, data, SIZEOF_LONG)
}

export function ptrace_set_regs(pid: integer, regs: &Reg) -> Error {
    return ptrace_ptr(PT_SETREGS, pid, (regs as unsafe::Pointer), 0)
}

export function ptrace_single_step(pid: integer) -> Error {
    return ptrace(PT_STEP, pid, 1, 0)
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
