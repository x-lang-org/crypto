// Copyright 2009,2010 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Darwin system calls.
// This file is compiled as ordinary Go code,
// but it is also input to mksyscall,
// which parses the //sys lines and generates system call stubs.
// Note that sometimes we use a lowercase //sys name and wrap
// it in our own nicer implementation, either here or in
// syscall_bsd.go or syscall_unix.go.

module unix

import fmt
import syscall as syscall_pkg
import unsafe

function fdopendir(fd: integer) -> (uintptr, Error) {
    let mutable dir: uintptr = 0
    _ = dir
    let mutable err: Error = nil
    _ = err
    let (r0, _, e1) = syscall_syscall_ptr(libc_fdopendir_trampoline_addr, (fd as uintptr), 0, 0)
    dir = (r0 as uintptr)
    if e1 != 0 {
        err = errno_err(e1)
    }
    return (dir, err)
}

let mutable libc_fdopendir_trampoline_addr: uintptr

export function getdirentries(fd: integer, mutable buf: [byte], basep: &uintptr) -> (integer, Error) {
    let mutable n: integer = 0
    let mutable err: Error = nil
    function() {
        let (mutable skip, _tmp) = seek(fd, 0, 1)
        err = _tmp
        if err != nil {
            (n, err) = (0, err)
            return
        }
        let (fd2, _tmp_1) = openat(fd, ".", O_RDONLY, 0)
        err = _tmp_1
        if err != nil {
            (n, err) = (0, err)
            return
        }
        let (d, _tmp_2) = fdopendir(fd2)
        err = _tmp_2
        if err != nil {
            close(fd2)
            (n, err) = (0, err)
            return
        }
        defer closedir_1(d)
        let mutable cnt: int64 = 0
        loop {
            let entry: Dirent = Dirent {}
            let entryp: &Dirent = nil
            let e = readdir_r_1(d, &entry, &entryp)
            if e != 0 {
                (n, err) = (n, errno_err(e))
                return
            }
            if entryp == nil {
                break
            }
            if skip > 0 {
                skip -= 1
                cnt += 1
                continue
            }
            let reclen = (entry.reclen as integer)
            if reclen > buf.length() {
                break
            }
            let s = unsafe::slice((((&entry) as unsafe::Pointer) as (&byte)), reclen)
            buf.copy_from(s)
            buf = buf[reclen..]
            n += reclen
            cnt += 1
        }
        (_, err) = seek(fd, cnt, 0)
        if err != nil {
            (n, err) = (n, err)
            return
        }
        (n, err) = (n, nil)
        return
    }()
    return (n, err)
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
    raw: RawSockaddrDatalink,
}

// SockaddrCtl implements the Sockaddr interface for AF_SYSTEM type sockets.
export struct SockaddrCtl {
    export id: uint32 `json:"ID" xml:"ID,xdefault"`,
    export unit: uint32 `json:"Unit" xml:"Unit,xdefault"`,
    raw: RawSockaddrCtl,
}

function (mutable sa: &SockaddrCtl).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    sa.raw.sc_len = SIZEOF_SOCKADDR_CTL
    sa.raw.sc_family = AF_SYSTEM
    sa.raw.ss_sysaddr = AF_SYS_CONTROL
    sa.raw.sc_id = sa.id
    sa.raw.sc_unit = sa.unit
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_CTL, nil)
}

// SockaddrVM implements the Sockaddr interface for AF_VSOCK type sockets.
// SockaddrVM provides access to Darwin VM sockets: a mechanism that enables
// bidirectional communication between a hypervisor and its guest virtual
// machines.
export struct SockaddrVM {
    export cid: uint32 `json:"CID" xml:"CID,xdefault"`,
    export port: uint32 `json:"Port" xml:"Port,xdefault"`,
    raw: RawSockaddrVM,
}

function (mutable sa: &SockaddrVM).sockaddr() -> (unsafe::Pointer, Socklen, Error) {
    sa.raw.len = SIZEOF_SOCKADDR_VM
    sa.raw.family = AF_VSOCK
    sa.raw.port = sa.port
    sa.raw.cid = sa.cid
    return (((&sa.raw) as unsafe::Pointer), SIZEOF_SOCKADDR_VM, nil)
}

function any_to_sockaddr_goos(fd: integer, rsa: &RawSockaddrAny) -> (Sockaddr, Error) {
    when rsa.addr.family is {
        AF_SYSTEM => {
            let pp = ((rsa as unsafe::Pointer) as (&RawSockaddrCtl))
            if pp.ss_sysaddr == AF_SYS_CONTROL {
                let mutable sa = &SockaddrCtl {}
                sa.id = pp.sc_id
                sa.unit = pp.sc_unit
                return (sa, nil)
            }
        }
        AF_VSOCK => {
            let pp_1 = ((rsa as unsafe::Pointer) as (&RawSockaddrVM))
            let mutable sa_1 = &SockaddrVM { cid: pp_1.cid, port: pp_1.port }
            return (sa_1, nil)
        }
    }
    return (nil, EAFNOSUPPORT)
}

// Some external packages rely on SYS___SYSCTL being defined to implement their
// own sysctl wrappers. Provide it here, even though direct syscalls are no
// longer supported on darwin.
export const SYS_SYSCTL_2 = SYS_SYSCTL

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
    return read_int(buf, unsafe::offsetof(Dirent {}.ino), unsafe::sizeof(Dirent {}.ino))
}

function dirent_reclen(buf: [byte]) -> (uint64, boolean) {
    return read_int(buf, unsafe::offsetof(Dirent {}.reclen), unsafe::sizeof(Dirent {}.reclen))
}

function dirent_namlen(buf: [byte]) -> (uint64, boolean) {
    return read_int(buf, unsafe::offsetof(Dirent {}.namlen), unsafe::sizeof(Dirent {}.namlen))
}

export function ptrace_attach(pid: integer) -> Error {
    return ptrace(PT_ATTACH, pid, 0, 0)
}

export function ptrace_detach(pid: integer) -> Error {
    return ptrace(PT_DETACH, pid, 0, 0)
}

export function ptrace_deny_attach() -> Error {
    return ptrace(PT_DENY_ATTACH, 0, 0, 0)
}

export function pipe(mutable p: [integer]) -> Error {
    let mutable err: Error = nil
    _ = err
    if p.length() != 2 {
        return EINVAL
    }
    let x: [int32; 2] = ([int32; 2])::zero()
    err = pipe_1(&x)
    if err == nil {
        p[0] = (x[0] as integer)
        p[1] = (x[1] as integer)
    }
    return err
}

export function getfsstat(buf: [Statfs_t], flags: integer) -> (integer, Error) {
    let mutable p0: unsafe::Pointer = nil
    let mutable bufsize: uintptr = 0
    if buf.length() > 0 {
        p0 = ((&buf[0]) as unsafe::Pointer)
        bufsize = unsafe::sizeof(Statfs_t {}) * (buf.length() as uintptr)
    }
    return getfsstat_1(p0, bufsize, flags)
}

function xattr_pointer(dest: [byte]) -> &byte {
    let mutable destp: &byte = nil
    if dest.length() > 0 {
        destp = &dest[0]
    }
    return destp
}

export function getxattr_2(path: string, attr: string, dest: [byte]) -> (integer, Error) {
    return getxattr_1(path, attr, xattr_pointer(dest), dest.length(), 0, 0)
}

export function lgetxattr_1(link_1: string, attr: string, dest: [byte]) -> (integer, Error) {
    return getxattr_1(link_1, attr, xattr_pointer(dest), dest.length(), 0, XATTR_NOFOLLOW)
}

export function fgetxattr_2(fd: integer, attr: string, dest: [byte]) -> (integer, Error) {
    return fgetxattr_1(fd, attr, xattr_pointer(dest), dest.length(), 0, 0)
}

export function setxattr_2(path: string, attr: string, data: [byte], flags: integer) -> Error {
    return setxattr_1(path, attr, xattr_pointer(data), data.length(), 0, flags)
}

export function lsetxattr_1(link_1: string, attr: string, data: [byte], flags: integer) -> Error {
    return setxattr_1(link_1, attr, xattr_pointer(data), data.length(), 0, flags | XATTR_NOFOLLOW)
}

export function fsetxattr_2(fd: integer, attr: string, data: [byte], flags: integer) -> Error {
    return fsetxattr_1(fd, attr, xattr_pointer(data), data.length(), 0, 0)
}

export function removexattr_2(path: string, attr: string) -> Error {
    return removexattr_1(path, attr, 0)
}

export function lremovexattr_1(link_1: string, attr: string) -> Error {
    return removexattr_1(link_1, attr, XATTR_NOFOLLOW)
}

export function fremovexattr_2(fd: integer, attr: string) -> Error {
    return fremovexattr_1(fd, attr, 0)
}

export function listxattr_2(path: string, dest: [byte]) -> (integer, Error) {
    return listxattr_1(path, xattr_pointer(dest), dest.length(), 0)
}

export function llistxattr_1(link_1: string, dest: [byte]) -> (integer, Error) {
    return listxattr_1(link_1, xattr_pointer(dest), dest.length(), XATTR_NOFOLLOW)
}

export function flistxattr_2(fd: integer, dest: [byte]) -> (integer, Error) {
    return flistxattr_1(fd, xattr_pointer(dest), dest.length(), 0)
}

export function kill(pid: integer, signum: syscall_pkg::Signal) -> Error {
    return kill_1(pid, (signum as integer), 1)
}

export function ioctl_ctl_info(fd: integer, ctl_info: &CtlInfo) -> Error {
    return ioctl_ptr(fd, CTLIOCGINFO, (ctl_info as unsafe::Pointer))
}

// IfreqMTU is struct ifreq used to get or set a network device's MTU.
export struct IfreqMTU {
    export name: [byte; IFNAMSIZ] `json:"Name" xml:"Name,xdefault"`,
    export mtu: int32 `json:"MTU" xml:"MTU,xdefault"`,
}

// IoctlGetIfreqMTU performs the SIOCGIFMTU ioctl operation on fd to get the MTU
// of the network device specified by ifname.
export function ioctl_get_ifreq_mtu(fd: integer, ifname: string) -> (&IfreqMTU, Error) {
    let ifreq: IfreqMTU = IfreqMTU {}
    ifreq.name[..].copy_from(ifname)
    let err = ioctl_ptr(fd, SIOCGIFMTU, ((&ifreq) as unsafe::Pointer))
    return (&ifreq, err)
}

// IoctlSetIfreqMTU performs the SIOCSIFMTU ioctl operation on fd to set the MTU
// of the network device specified by ifreq.Name.
export function ioctl_set_ifreq_mtu(fd: integer, ifreq: &IfreqMTU) -> Error {
    return ioctl_ptr(fd, SIOCSIFMTU, (ifreq as unsafe::Pointer))
}

export function renamex_np(from: string, to: string, flag: uint32) -> Error {
    return renamex_np_1(from, to, flag)
}

export function renameatx_np(fromfd: integer, from: string, tofd: integer, to: string, flag: uint32) -> Error {
    return renameatx_np_1(fromfd, from, tofd, to, flag)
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
    let mutable written: integer = 0
    _ = written
    let mutable err: Error = nil
    _ = err
    if RACEENABLED {
        race_release_merge(((&io_sync) as unsafe::Pointer))
    }
    let length = (count as int64)
    err = sendfile_1(infd, outfd, *offset, &length, nil, 0)
    written = (length as integer)
    return (written, err)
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

export function getsockopt_tcp_connection_info(fd: integer, level: integer, opt: integer) -> (&TCPConnectionInfo, Error) {
    let value: TCPConnectionInfo = TCPConnectionInfo {}
    let vallen = (SIZEOF_TCP_CONNECTION_INFO as Socklen)
    let err = getsockopt(fd, level, opt, ((&value) as unsafe::Pointer), &vallen)
    return (&value, err)
}

export function sysctl_kinfo_proc(name: string, args: [integer]...) -> (&KinfoProc, Error) {
    let (mib, err) = sysctlmib(name, args...)
    if err != nil {
        return (nil, err)
    }
    let kinfo: KinfoProc = KinfoProc {}
    let n = (SIZEOF_KINFO_PROC as uintptr)
    {
        let err_1 = sysctl_1(mib, (((&kinfo) as unsafe::Pointer) as (&byte)), &n, nil, 0)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    if n != SIZEOF_KINFO_PROC {
        return (nil, EIO)
    }
    return (&kinfo, nil)
}

export function sysctl_kinfo_proc_slice(name: string, args: [integer]...) -> ([KinfoProc], Error) {
    let (mib, err) = sysctlmib(name, args...)
    if err != nil {
        return (nil, err)
    }
    loop {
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
        if (n % SIZEOF_KINFO_PROC) != 0 {
            return (nil, fmt::errorf("sysctl() returned a size of %d, which is not a multiple of %d", n, SIZEOF_KINFO_PROC))
        }
        let buf = ([KinfoProc])::with_length(n / SIZEOF_KINFO_PROC)
        {
            let err_2 = sysctl_1(mib, (((&buf[0]) as unsafe::Pointer) as (&byte)), &n, nil, 0)
            if err_2 != nil {
                if err_2 == ENOMEM {
                    continue
                }
                return (nil, err_2)
            }
        }
        if (n % SIZEOF_KINFO_PROC) != 0 {
            return (nil, fmt::errorf("sysctl() returned a size of %d, which is not a multiple of %d", n, SIZEOF_KINFO_PROC))
        }
        return (buf[..<n / SIZEOF_KINFO_PROC], nil)
    }
}

export function pthread_chdir(path: string) -> Error {
    return pthread_chdir_np(path)
}

export function pthread_fchdir(fd: integer) -> Error {
    return pthread_fchdir_np(fd)
}

// Connectx calls connectx(2) to initiate a connection on a socket.
//
// srcIf, srcAddr, and dstAddr are filled into a [SaEndpoints] struct and passed as the endpoints argument.
//
//   - srcIf is the optional source interface index. 0 means unspecified.
//   - srcAddr is the optional source address. nil means unspecified.
//   - dstAddr is the destination address.
//
// On success, Connectx returns the number of bytes enqueued for transmission.
export function connectx(fd: integer, src_if: uint32, src_addr: Sockaddr, dst_addr: Sockaddr, associd: SaeAssocID, flags: uint32, iov: [Iovec], connid: &SaeConnID) -> (uintptr, Error) {
    let mutable n: uintptr = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let mutable endpoints = SaEndpoints { srcif: src_if }
    if src_addr != nil {
        let (addrp, addrlen, mutable err_1) = src_addr.sockaddr()
        if err_1 != nil {
            return (0, err_1)
        }
        endpoints.srcaddr = (addrp as (&RawSockaddr))
        endpoints.srcaddrlen = (addrlen as uint32)
    }
    if dst_addr != nil {
        let (addrp_1, addrlen_1, mutable err_2) = dst_addr.sockaddr()
        if err_2 != nil {
            return (0, err_2)
        }
        endpoints.dstaddr = (addrp_1 as (&RawSockaddr))
        endpoints.dstaddrlen = (addrlen_1 as uint32)
    }
    err = connectx_1(fd, &endpoints, associd, flags, iov, &n, connid)
    return (n, err)
}
