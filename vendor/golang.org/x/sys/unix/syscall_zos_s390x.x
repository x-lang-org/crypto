// Copyright 2020 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build zos && s390x

// Many of the following syscalls are not available on all versions of z/OS.
// Some missing calls have legacy implementations/simulations but others
// will be missing completely. To achieve consistent failing behaviour on
// legacy systems, we first test the function pointer via a safeloading
// mechanism to see if the function exists on a given system. Then execution
// is branched to either continue the function call, or return an error.

module unix

import bytes
import fmt
import os
import reflect
import regexp
import runtime
import sort
import strings
import sync as sync_pkg
import syscall as syscall_pkg
import unsafe

//x:noescape
export extern function get_zos_lib_vec() -> uintptr

function init() {
    let (r0, _, _) = call_le_func_with_ptr_return(get_zos_lib_vec() + (SYS_GETENV_A_1 << 4), (((&(("__ZOS_XSYSTRACE\x00" as [byte]))[0]) as unsafe::Pointer) as uintptr))
    if r0 != 0 {
        let (n, _, _) = call_le_func_with_ptr_return(get_zos_lib_vec() + (SYS_ATOI_A << 4), r0)
        zos_trace_level = (n as integer)
        let (r0_1, _, _) = call_le_func_with_ptr_return(get_zos_lib_vec() + (SYS_GETENV_A_1 << 4), (((&(("__ZOS_XSYSTRACEFD\x00" as [byte]))[0]) as unsafe::Pointer) as uintptr))
        if r0_1 != 0 {
            let (fd, _, _) = call_le_func_with_ptr_return(get_zos_lib_vec() + (SYS_ATOI_A << 4), r0_1)
            let f = os::new_file(fd, "zostracefile")
            if f != nil {
                zos_tracefile = f
            }
        }
    }
}

//x:noescape
export extern function call_le_func_with_err(funcdesc: uintptr, parms: [uintptr]...) -> (uintptr, uintptr, Errno)

//x:noescape
export extern function call_le_func_with_ptr_return(funcdesc: uintptr, parms: [uintptr]...) -> (uintptr, uintptr, Errno)

// -------------------------------
// pointer validity test
// good pointer returns 0
// bad pointer returns 1
//
//x:nosplit
extern function ptrtest(_: uintptr) -> uint64

// Load memory at ptr location with error handling if the location is invalid
//
//x:noescape
extern function safeload(ptr: uintptr) -> (uintptr, uintptr)

const ENTRYPOINT_LOCATION_OFFSET = 8
const XPLINK_EYECATCHER = 0x00c300c500c500f1
const EYECATCHER_OFFSET = 16
const PPA1_LOCATION_OFFSET = 8
const NAME_LEN_OFFSET = 0x14
const NAME_OFFSET = 0x16

function get_ppa_offset(funcptr: uintptr) -> int64 {
    let (entrypoint, mutable err) = safeload(funcptr + ENTRYPOINT_LOCATION_OFFSET)
    if err != 0 {
        return -1
    }
    let (val, _tmp) = safeload(entrypoint - EYECATCHER_OFFSET)
    err = _tmp
    if err != 0 {
        return -1
    }
    if val != XPLINK_EYECATCHER {
        return -1
    }
    let (mutable ppaoff, _tmp_1) = safeload(entrypoint - PPA1_LOCATION_OFFSET)
    err = _tmp_1
    if err != 0 {
        return -1
    }
    ppaoff >>= 32
    return (ppaoff as int64)
}

// TODO: currently mksyscall_zos_s390x.go generate empty string for funcName
// have correct funcName pass to the funcptrtest function
function funcptrtest(funcptr: uintptr, func_name: string) -> uint64 {
    let (entrypoint, mutable err) = safeload(funcptr + ENTRYPOINT_LOCATION_OFFSET)
    if err != 0 {
        return 1
    }
    let ppaoff = get_ppa_offset(funcptr)
    if ppaoff == -1 {
        return 1
    }
    let ppa1 = (entrypoint - EYECATCHER_OFFSET) + (ppaoff as uintptr)
    let (mutable name_len, _tmp) = safeload(ppa1 + NAME_LEN_OFFSET)
    err = _tmp
    if err != 0 {
        return 1
    }
    name_len >>= 48
    if name_len > 128 {
        return 1
    }
    if func_name == "" {
        return 0
    }
    let mutable funcname: [byte; 128] = ([byte; 128])::zero()
    {
        let mutable i = 0
        while i < (name_len as integer) {
            let (v, mutable err_1) = safeload(ppa1 + NAME_OFFSET + (i as uintptr))
            if err_1 != 0 {
                return 1
            }
            funcname[i] = ((v >> 56) as byte)
            funcname[i + 1] = ((v >> 48) as byte)
            funcname[i + 2] = ((v >> 40) as byte)
            funcname[i + 3] = ((v >> 32) as byte)
            funcname[i + 4] = ((v >> 24) as byte)
            funcname[i + 5] = ((v >> 16) as byte)
            funcname[i + 6] = ((v >> 8) as byte)
            funcname[i + 7] = (v as byte)
            i += 8
        }
    }
    runtime::call_le_func_by_ptr(runtime::xplink_libvec + (SYS_E2_A_L << 4), ([uintptr]) { (((&funcname[0]) as unsafe::Pointer) as uintptr), name_len })
    let name = (funcname[..<name_len] as string)
    if name != func_name {
        return 1
    }
    return 0
}

// For detection of capabilities on a system.
// Is function descriptor f a valid function?
function is_valid_le_func(f: uintptr) -> Error {
    let ret = funcptrtest(f, "")
    if ret != 0 {
        return fmt::errorf("Bad pointer, not an LE function ")
    }
    return nil
}

// Retrieve function name from descriptor
function get_le_func_name(f: uintptr) -> (string, Error) {
    let entry = (((f as unsafe::Pointer) as (&[uintptr; 2])))[1]
    let preamp = ((((entry - EYECATCHER_OFFSET) as unsafe::Pointer) as (&[uint32; 4])))
    let offset_ppa1 = preamp[2]
    if offset_ppa1 > 0x0ffff {
        return ("", fmt::errorf("PPA1 offset seems too big 0x%x\n", offset_ppa1))
    }
    let ppa1 = ((preamp as unsafe::Pointer) as uintptr) + (offset_ppa1 as uintptr)
    let res = ptrtest(ppa1)
    if res != 0 {
        return ("", fmt::errorf("PPA1 address not valid"))
    }
    let size = *(((ppa1 + NAME_LEN_OFFSET) as unsafe::Pointer) as (&uint16))
    if size > 128 {
        return ("", fmt::errorf("Function name seems too long, length=%d\n", size))
    }
    let name: [byte; 128] = ([byte; 128])::zero()
    let funcname = (((ppa1 + NAME_OFFSET) as unsafe::Pointer) as (&[byte; 128]))
    name[0..<size].copy_from(funcname[0..<size])
    runtime::call_le_func_by_ptr(runtime::xplink_libvec + (SYS_E2_A_L << 4), ([uintptr]) { (((&name[0]) as unsafe::Pointer) as uintptr), (size as uintptr) })
    return ((name[..<size] as string), nil)
}

// Check z/OS version
function zos_le_version() -> (uint32, uint32) {
    let mutable version: uint32 = 0
    _ = version
    let mutable release: uint32 = 0
    _ = release
    let mutable p1 = (*(((1208 as uintptr) as unsafe::Pointer) as (&uintptr))) >> 32
    p1 = *((((p1 + 88) as uintptr) as unsafe::Pointer) as (&uintptr))
    p1 = *((((p1 + 8) as uintptr) as unsafe::Pointer) as (&uintptr))
    p1 = *((((p1 + 984) as uintptr) as unsafe::Pointer) as (&uintptr))
    let vrm = *(((p1 + 80) as unsafe::Pointer) as (&uint32))
    version = (vrm & 0x00ff0000) >> 16
    release = (vrm & 0x0000ff00) >> 8
    return (version, release)
}

// returns a zos C FILE * for stdio fd 0, 1, 2
export function zos_stdio_filep(fd: int32) -> uintptr {
    return ((*((((*((((*((((((*(((1208 as uintptr) as unsafe::Pointer) as (&uint32))) as uint64) + 80) as uintptr) as unsafe::Pointer) as (&uint64)) + (((fd + 2) << 3) as uint64)) as uintptr) as unsafe::Pointer) as (&uint64))) as uintptr) as unsafe::Pointer) as (&uint64))) as uintptr)
}

function copy_stat(mutable stat_2: &Stat_t, stat_le: &Stat_LE_t) {
    stat_2.dev = (stat_le.dev as uint64)
    stat_2.ino = (stat_le.ino as uint64)
    stat_2.nlink = (stat_le.nlink as uint64)
    stat_2.mode = (stat_le.mode as uint32)
    stat_2.uid = (stat_le.uid as uint32)
    stat_2.gid = (stat_le.gid as uint32)
    stat_2.rdev = (stat_le.rdev as uint64)
    stat_2.size = stat_le.size
    stat_2.atim.sec = (stat_le.atim as int64)
    stat_2.atim.nsec = 0
    stat_2.mtim.sec = (stat_le.mtim as int64)
    stat_2.mtim.nsec = 0
    stat_2.ctim.sec = (stat_le.ctim as int64)
    stat_2.ctim.nsec = 0
    stat_2.blksize = (stat_le.blksize as int64)
    stat_2.blocks = stat_le.blocks
}

extern function svc_call(fnptr: unsafe::Pointer, argv: &unsafe::Pointer, dsa: &uint64)

extern function svc_load(name: &byte) -> unsafe::Pointer

extern function svc_unload(name: &byte, fnptr: unsafe::Pointer) -> int64

export function (d: &Dirent).name_string() -> string {
    if d == nil {
        return ""
    }
    let s = (d.name[..] as string)
    let idx = strings::index_byte(s, 0)
    if idx == -1 {
        return s
    } else {
        return s[..<idx]
    }
}

export function decode_data(mutable dest: [byte], sz: integer, val: uint64) {
    {
        let mutable i = 0
        while i < sz {
            dest[sz - 1 - i] = (((val >> (((i * 8) as uint64))) & 0xff) as byte)
            i += 1
        }
    }
}

export function encode_data(data: [byte]) -> uint64 {
    let mutable value: uint64 = 0
    let sz = data.length()
    {
        let mutable i = 0
        while i < sz {
            value |= (data[i] as uint64) << (((sz - i - 1) * 8) as uint64)
            i += 1
        }
    }
    return value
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
    {
        let mutable i = 0
        while i < sa.addr.length() {
            sa.raw.addr[i] = sa.addr[i]
            i += 1
        }
    }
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
    {
        let mutable i = 0
        while i < sa.addr.length() {
            sa.raw.addr[i] = sa.addr[i]
            i += 1
        }
    }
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
    {
        let mutable i = 0
        while i < n {
            sa.raw.path[i] = (name[i] as int8)
            i += 1
        }
    }
    return (((&sa.raw) as unsafe::Pointer), (sa.raw.len as Socklen), nil)
}

function any_to_sockaddr(_: integer, rsa: &RawSockaddrAny) -> (Sockaddr, Error) {
    when rsa.addr.family is {
        AF_UNIX => {
            let mutable pp = ((rsa as unsafe::Pointer) as (&RawSockaddrUnix))
            let mutable sa = &SockaddrUnix {}
            if (pp.len != 0) and (pp.path[0] == 0) {
                pp.path[0] = '@'
            }
            let mutable n = 0
            while (n < (pp.len as integer)) and (pp.path[n] != 0) {
                n += 1
            }
            sa.name = (unsafe::slice((((&pp.path[0]) as unsafe::Pointer) as (&byte)), n) as string)
            return (sa, nil)
        }
        AF_INET => {
            let mutable pp_1 = ((rsa as unsafe::Pointer) as (&RawSockaddrInet4))
            let mutable sa_1 = &SockaddrInet4 {}
            let p = (((&pp_1.port) as unsafe::Pointer) as (&[byte; 2]))
            sa_1.port = ((p[0] as integer) << 8) + (p[1] as integer)
            {
                let mutable i = 0
                while i < sa_1.addr.length() {
                    sa_1.addr[i] = pp_1.addr[i]
                    i += 1
                }
            }
            return (sa_1, nil)
        }
        AF_INET6 => {
            let mutable pp_2 = ((rsa as unsafe::Pointer) as (&RawSockaddrInet6))
            let mutable sa_2 = &SockaddrInet6 {}
            let p_1 = (((&pp_2.port) as unsafe::Pointer) as (&[byte; 2]))
            sa_2.port = ((p_1[0] as integer) << 8) + (p_1[1] as integer)
            sa_2.zone_id = pp_2.scope_id
            {
                let mutable i_1 = 0
                while i_1 < sa_2.addr.length() {
                    sa_2.addr[i_1] = pp_2.addr[i_1]
                    i_1 += 1
                }
            }
            return (sa_2, nil)
        }
    }
    return (nil, EAFNOSUPPORT)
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
    (sa, err) = any_to_sockaddr(0, &rsa)
    if err != nil {
        close(nfd)
        nfd = 0
    }
    return (nfd, sa, err)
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
    (sa, err) = any_to_sockaddr(0, &rsa)
    if err != nil {
        close(nfd)
        nfd = 0
    }
    return (nfd, sa, err)
}

export function ctermid() -> (string, Error) {
    let mutable tty: string = ""
    _ = tty
    let termdev: [byte; 1025] = ([byte; 1025])::zero()
    runtime::enter_syscall()
    let (r0, err2, err1) = call_le_func_with_ptr_return(get_zos_lib_vec() + (SYS_CTERMID_A << 4), (((&termdev[0]) as unsafe::Pointer) as uintptr))
    runtime::exit_syscall()
    if r0 == 0 {
        return ("", fmt::errorf("%s (errno2=0x%x)\n", err1.error(), err2))
    }
    let s = (termdev[..] as string)
    let idx = strings::index(s, ((0 as character) as string))
    if idx == -1 {
        tty = s
    } else {
        tty = s[..<idx]
    }
    return (tty, nil)
}

export function (mutable iov: &Iovec).set_len(length: integer) {
    iov.len = (length as uint64)
}

export function (mutable msghdr: &Msghdr).set_controllen(length: integer) {
    msghdr.controllen = (length as int32)
}

export function (mutable cmsg: &Cmsghdr).set_len(length: integer) {
    cmsg.len = (length as int32)
}

export function faccessat2(dirfd_1: integer, path: string, mode: uint32, flags: integer) -> Error {
    return faccessat_2(dirfd_1, path, mode, flags)
}

export function fstat(fd: integer, stat_2: &Stat_t) -> Error {
    let mutable err: Error = nil
    _ = err
    let stat_le: Stat_LE_t = Stat_LE_t {}
    err = fstat_1(fd, &stat_le)
    copy_stat(stat_2, &stat_le)
    return err
}

export function fstatat(dirfd_1: integer, path: string, stat_2: &Stat_t, flags: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    let stat_le: Stat_LE_t = Stat_LE_t {}
    err = fstatat_2(dirfd_1, path, &stat_le, flags)
    copy_stat(stat_2, &stat_le)
    return err
}

function impl_getxattr(path: string, attr: string, dest: [byte]) -> (integer, Error) {
    let mutable sz: integer = 0
    _ = sz
    let mutable err: Error = nil
    _ = err
    let mutable p0: &byte = nil
    (p0, err) = byte_ptr_from_string(path)
    if err != nil {
        return (sz, err)
    }
    let mutable p1: &byte = nil
    (p1, err) = byte_ptr_from_string(attr)
    if err != nil {
        return (sz, err)
    }
    let mutable p2: unsafe::Pointer = nil
    if dest.length() > 0 {
        p2 = ((&dest[0]) as unsafe::Pointer)
    } else {
        p2 = ((&zero) as unsafe::Pointer)
    }
    let (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_GETXATTR_A << 4), ((p0 as unsafe::Pointer) as uintptr), ((p1 as unsafe::Pointer) as uintptr), (p2 as uintptr), (dest.length() as uintptr))
    sz = (r0 as integer)
    if (r0 as int64) == -1 {
        err = errno_err2(e1, e2)
    }
    return (sz, err)
}

//x:nosplit
extern function get_getxattr_addr() -> &((path: string, attr: string, dest: [byte]) -> (integer, Error))

export let getxattr_2 = enter_getxattr

function enter_getxattr(path: string, attr: string, dest: [byte]) -> (integer, Error) {
    let funcref = get_getxattr_addr()
    if valid_getxattr() {
        *funcref = impl_getxattr
    } else {
        *funcref = error_getxattr
    }
    return (*funcref)(path, attr, dest)
}

function error_getxattr(path: string, attr: string, dest: [byte]) -> (integer, Error) {
    return (-1, ENOSYS)
}

function valid_getxattr() -> boolean {
    if funcptrtest(get_zos_lib_vec() + (SYS_GETXATTR_A << 4), "") == 0 {
        {
            let (name, err) = get_le_func_name(get_zos_lib_vec() + (SYS_GETXATTR_A << 4))
            if err == nil {
                return name == "__getxattr_a"
            }
        }
    }
    return false
}

function impl_setxattr(path: string, attr: string, data: [byte], flags: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    let mutable p0: &byte = nil
    (p0, err) = byte_ptr_from_string(path)
    if err != nil {
        return err
    }
    let mutable p1: &byte = nil
    (p1, err) = byte_ptr_from_string(attr)
    if err != nil {
        return err
    }
    let mutable p2: unsafe::Pointer = nil
    if data.length() > 0 {
        p2 = ((&data[0]) as unsafe::Pointer)
    } else {
        p2 = ((&zero) as unsafe::Pointer)
    }
    let (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_SETXATTR_A << 4), ((p0 as unsafe::Pointer) as uintptr), ((p1 as unsafe::Pointer) as uintptr), (p2 as uintptr), (data.length() as uintptr), (flags as uintptr))
    if (r0 as int64) == -1 {
        err = errno_err2(e1, e2)
    }
    return err
}

//x:nosplit
extern function get_setxattr_addr() -> &((path: string, attr: string, data: [byte], flags: integer) -> Error)

export let setxattr_2 = enter_setxattr

function enter_setxattr(path: string, attr: string, data: [byte], flags: integer) -> Error {
    let funcref = get_setxattr_addr()
    if valid_setxattr() {
        *funcref = impl_setxattr
    } else {
        *funcref = error_setxattr
    }
    return (*funcref)(path, attr, data, flags)
}

function error_setxattr(path: string, attr: string, data: [byte], flags: integer) -> Error {
    return ENOSYS
}

function valid_setxattr() -> boolean {
    if funcptrtest(get_zos_lib_vec() + (SYS_SETXATTR_A << 4), "") == 0 {
        {
            let (name, err) = get_le_func_name(get_zos_lib_vec() + (SYS_SETXATTR_A << 4))
            if err == nil {
                return name == "__setxattr_a"
            }
        }
    }
    return false
}

//x:nosplit
extern function get_pipe2_addr() -> &(([integer], integer) -> Error)

export let pipe2_2 = pipe2_enter

function pipe2_enter(p: [integer], flags: integer) -> Error {
    if funcptrtest(get_zos_lib_vec() + (SYS_PIPE2 << 4), "") == 0 {
        *get_pipe2_addr() = pipe2_impl
    } else {
        *get_pipe2_addr() = pipe2_error
    }
    return (*get_pipe2_addr())(p, flags)
}

function pipe2_impl(mutable p: [integer], flags: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    let pp: [C_int; 2] = ([C_int; 2])::zero()
    let (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_PIPE2 << 4), (((&pp[0]) as unsafe::Pointer) as uintptr), (flags as uintptr))
    if (r0 as int64) == -1 {
        err = errno_err2(e1, e2)
    } else {
        p[0] = (pp[0] as integer)
        p[1] = (pp[1] as integer)
    }
    return err
}

function pipe2_error(p: [integer], flags: integer) -> Error {
    return fmt::errorf("Pipe2 is not available on this system")
}

export function readdir(dir: uintptr) -> (&Dirent, Error) {
    let mutable dirent: &Dirent = nil
    _ = dirent
    let mutable err: Error = nil
    _ = err
    runtime::enter_syscall()
    let (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_READDIR_A << 4), (dir as uintptr))
    runtime::exit_syscall()
    dirent = ((r0 as unsafe::Pointer) as (&Dirent))
    if (r0 as int64) == -1 {
        err = errno_err2(e1, e2)
    }
    return (dirent, err)
}

export function ptsname(fd: integer) -> (string, Error) {
    let mutable name: string = ""
    _ = name
    let mutable err: Error = nil
    _ = err
    runtime::enter_syscall()
    let (r0, e2, e1) = call_le_func_with_ptr_return(get_zos_lib_vec() + (SYS_PTSNAME_A << 4), (fd as uintptr))
    runtime::exit_syscall()
    if r0 == 0 {
        err = errno_err2(e1, e2)
    } else {
        name = u2s((r0 as unsafe::Pointer))
    }
    return (name, err)
}

function u2s(cstr: unsafe::Pointer) -> string {
    let str = (cstr as (&[uint8; 1024]))
    let mutable i = 0
    while str[i] != 0 {
        i += 1
    }
    return (str[..<i] as string)
}

export function close(fd: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    runtime::enter_syscall()
    let (mutable r0, mutable e2, mutable e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_CLOSE << 4), (fd as uintptr))
    runtime::exit_syscall()
    {
        let mutable i = 0
        while (e1 == EAGAIN) and (i < 10) {
            runtime::enter_syscall()
            call_le_func_with_err(get_zos_lib_vec() + (SYS_USLEEP << 4), (10 as uintptr))
            runtime::exit_syscall()
            runtime::enter_syscall()
            (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_CLOSE << 4), (fd as uintptr))
            runtime::exit_syscall()
            i += 1
        }
    }
    if r0 != 0 {
        err = errno_err2(e1, e2)
    }
    return err
}

// Dummy function: there are no semantics for Madvise on z/OS
export function madvise(b: [byte], advice: integer) -> Error {
    return nil
}

export function mmap(fd: integer, offset: int64, length: integer, prot: integer, flags: integer) -> ([byte], Error) {
    return mapper.mmap(fd, offset, length, prot, flags)
}

export function munmap(b: [byte]) -> Error {
    return mapper.munmap(b)
}

export function mmap_ptr(fd: integer, offset: int64, addr: unsafe::Pointer, length: uintptr, prot: integer, flags: integer) -> (unsafe::Pointer, Error) {
    let mutable err: Error = nil
    _ = err
    let (xaddr, _tmp) = mapper.mmap_field((addr as uintptr), length, prot, flags, fd, offset)
    err = _tmp
    return ((xaddr as unsafe::Pointer), err)
}

export function munmap_ptr(addr: unsafe::Pointer, length: uintptr) -> Error {
    return mapper.munmap_field((addr as uintptr), length)
}

export function getpgrp() -> integer {
    let mutable pid: integer = 0
    _ = pid
    (pid, _) = getpgid(0)
    return pid
}

export function getrusage(who: integer, mutable rusage: &Rusage) -> Error {
    let mutable err: Error = nil
    _ = err
    let ruz: Rusage_zos = Rusage_zos {}
    err = getrusage_1(who, &ruz)
    rusage.utime.sec = ruz.utime.sec
    rusage.utime.usec = (ruz.utime.usec as int64)
    rusage.stime.sec = ruz.stime.sec
    rusage.stime.usec = (ruz.stime.usec as int64)
    return err
}

export function lstat(path: string, stat_2: &Stat_t) -> Error {
    let mutable err: Error = nil
    _ = err
    let stat_le: Stat_LE_t = Stat_LE_t {}
    err = lstat_1(path, &stat_le)
    copy_stat(stat_2, &stat_le)
    return err
}

// for checking symlinks begins with $VERSION/ $SYSNAME/ $SYSSYMR/ $SYSSYMA/
function is_special_path(path: [byte]) -> boolean {
    let special = ([[byte; 8]; 4]) { ([byte; 8]) { 'V', 'E', 'R', 'S', 'I', 'O', 'N', '/' }, ([byte; 8]) { 'S', 'Y', 'S', 'N', 'A', 'M', 'E', '/' }, ([byte; 8]) { 'S', 'Y', 'S', 'S', 'Y', 'M', 'R', '/' }, ([byte; 8]) { 'S', 'Y', 'S', 'S', 'Y', 'M', 'A', '/' } }
    let mutable i: integer = 0
    let mutable j: integer = 0
    {
        i = 0
        while i < special.length() {
            {
                j = 0
                while j < special[i].length() {
                    if path[j] != special[i][j] {
                        break
                    }
                    j += 1
                }
            }
            if j == special[i].length() {
                return true
            }
            i += 1
        }
    }
    return false
}

function realpath(srcpath: string, abspath: [byte]) -> (integer, integer) {
    let mutable source: [byte; 1024] = ([byte; 1024])::zero()
    source[..].copy_from(srcpath)
    source[srcpath.length()] = 0
    let ret = runtime::call_le_func_by_ptr(runtime::xplink_libvec + (SYS_REALPATH_A << 4), ([uintptr]) { (((&source[0]) as unsafe::Pointer) as uintptr), (((&abspath[0]) as unsafe::Pointer) as uintptr) })
    if ret != 0 {
        let index = bytes::index_byte(abspath[..], (0 as byte))
        if index != -1 {
            return (index, 0)
        }
    } else {
        let errptr = ((runtime::call_le_func_by_ptr(runtime::xplink_libvec + (SYS_ERRNO << 4), ([uintptr])::with_length(0)) as unsafe::Pointer) as (&integer))
        return (0, *errptr)
    }
    return (0, 245)
}

export function readlink(path: string, buf: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let mutable p0: &byte = nil
    (p0, err) = byte_ptr_from_string(path)
    if err != nil {
        return (n, err)
    }
    let mutable p1: unsafe::Pointer = nil
    if buf.length() > 0 {
        p1 = ((&buf[0]) as unsafe::Pointer)
    } else {
        p1 = ((&zero) as unsafe::Pointer)
    }
    n = (runtime::call_le_func_by_ptr(runtime::xplink_libvec + (SYS_READLINK_A << 4), ([uintptr]) { ((p0 as unsafe::Pointer) as uintptr), (p1 as uintptr), (buf.length() as uintptr) }) as integer)
    runtime::keep_alive((p0 as unsafe::Pointer))
    if n == -1 {
        let value = *((runtime::call_le_func_by_ptr(runtime::xplink_libvec + (SYS_ERRNO << 4), ([uintptr])::with_length(0)) as unsafe::Pointer) as (&int32))
        err = errno_err((value as Errno))
    } else {
        if buf[0] == '$' {
            if is_special_path(buf[1..<9]) {
                let (cnt, err1) = realpath(path, buf)
                if err1 == 0 {
                    n = cnt
                }
            }
        }
    }
    return (n, err)
}

function impl_readlinkat(dirfd_1: integer, path: string, buf: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let mutable p0: &byte = nil
    (p0, err) = byte_ptr_from_string(path)
    if err != nil {
        return (n, err)
    }
    let mutable p1: unsafe::Pointer = nil
    if buf.length() > 0 {
        p1 = ((&buf[0]) as unsafe::Pointer)
    } else {
        p1 = ((&zero) as unsafe::Pointer)
    }
    runtime::enter_syscall()
    let (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_READLINKAT_A << 4), (dirfd_1 as uintptr), ((p0 as unsafe::Pointer) as uintptr), (p1 as uintptr), (buf.length() as uintptr))
    runtime::exit_syscall()
    n = (r0 as integer)
    if (r0 as int64) == -1 {
        err = errno_err2(e1, e2)
        return (n, err)
    } else {
        if buf[0] == '$' {
            if is_special_path(buf[1..<9]) {
                let (cnt, err1) = realpath(path, buf)
                if err1 == 0 {
                    n = cnt
                }
            }
        }
    }
    return (n, err)
}

//x:nosplit
extern function get_readlinkat_addr() -> &((dirfd: integer, path: string, buf: [byte]) -> (integer, Error))

export let readlinkat_1 = enter_readlinkat

function enter_readlinkat(dirfd_1: integer, path: string, buf: [byte]) -> (integer, Error) {
    let funcref = get_readlinkat_addr()
    if funcptrtest(get_zos_lib_vec() + (SYS_READLINKAT_A << 4), "") == 0 {
        *funcref = impl_readlinkat
    } else {
        *funcref = error_readlinkat
    }
    return (*funcref)(dirfd_1, path, buf)
}

function error_readlinkat(dirfd_1: integer, path: string, buf: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    n = -1
    err = ENOSYS
    return (n, err)
}

export function stat(path: string, sta: &Stat_t) -> Error {
    let mutable err: Error = nil
    _ = err
    let stat_le: Stat_LE_t = Stat_LE_t {}
    err = stat_1(path, &stat_le)
    copy_stat(sta, &stat_le)
    return err
}

export function open(path: string, mutable mode: integer, perm: uint32) -> (integer, Error) {
    if (mode & O_ACCMODE) == 0 {
        mode |= O_RDONLY
    }
    return open_1(path, mode, perm)
}

export function openat(dirfd_1: integer, path: string, mutable flags: integer, mode: uint32) -> (integer, Error) {
    if (flags & O_ACCMODE) == 0 {
        flags |= O_RDONLY
    }
    return openat_2(dirfd_1, path, flags, mode)
}

export function openat2(dirfd_1: integer, path: string, mutable how: &OpenHow) -> (integer, Error) {
    if (how.flags & O_ACCMODE) == 0 {
        how.flags |= O_RDONLY
    }
    return openat2_2(dirfd_1, path, how, SIZEOF_OPEN_HOW)
}

export function zos_fd_to_path(dirfd_1: integer) -> (string, Error) {
    let buffer: [byte; 1024] = ([byte; 1024])::zero()
    runtime::enter_syscall()
    let (ret, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_W_IOCTL << 4), (dirfd_1 as uintptr), 17, 1024, (((&buffer[0]) as unsafe::Pointer) as uintptr))
    runtime::exit_syscall()
    if ret == 0 {
        let mutable zb = bytes::index_byte(buffer[..], 0)
        if zb == -1 {
            zb = buffer.length()
        }
        call_le_func_with_err(get_zos_lib_vec() + (SYS_E2_A_L << 4), (((&buffer[0]) as unsafe::Pointer) as uintptr), (zb as uintptr))
        return ((buffer[..<zb] as string), nil)
    }
    return ("", errno_err2(e1, e2))
}

export function remove(path: string) -> Error {
    return remove_1(path)
}

export const IMPLEMENTS_GETWD = true

export function getcwd(buf: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let mutable p: unsafe::Pointer = nil
    if buf.length() > 0 {
        p = ((&buf[0]) as unsafe::Pointer)
    } else {
        p = ((&zero) as unsafe::Pointer)
    }
    runtime::enter_syscall()
    let (r0, e2, e1) = call_le_func_with_ptr_return(get_zos_lib_vec() + (SYS_GETCWD_A << 4), (p as uintptr), (buf.length() as uintptr))
    runtime::exit_syscall()
    n = clen(buf) + 1
    if r0 == 0 {
        err = errno_err2(e1, e2)
    }
    return (n, err)
}

export function getwd() -> (string, Error) {
    let mutable err: Error = nil
    _ = err
    let buf: [byte; PATH_MAX] = ([byte; PATH_MAX])::zero()
    let (n, _tmp) = getcwd(buf[0..])
    err = _tmp
    if err != nil {
        return ("", err)
    }
    if (n < 1) or (n > buf.length()) or (buf[n - 1] != 0) {
        return ("", EINVAL)
    }
    return ((buf[0..<n - 1] as string), nil)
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
    if (n < 0) or (n > (1 << 20)) {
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

extern function gettid_1() -> uint64

export function gettid() -> integer {
    return (gettid_1() as integer)
}

export type WaitStatus = uint32

const MASK = 0x7F
const CORE = 0x80
const EXITED = 0x00
const STOPPED = 0x7F
const SHIFT = 8

export function (w: WaitStatus).exited() -> boolean {
    return (w & MASK) == EXITED
}

export function (w: WaitStatus).signaled() -> boolean {
    return ((w & MASK) != STOPPED) and ((w & MASK) != EXITED)
}

export function (w: WaitStatus).stopped() -> boolean {
    return (w & 0xFF) == STOPPED
}

export function (w: WaitStatus).continued() -> boolean {
    return w == 0xFFFF
}

export function (w: WaitStatus).core_dump() -> boolean {
    return w.signaled() and ((w & CORE) != 0)
}

export function (w: WaitStatus).exit_status() -> integer {
    if not w.exited() {
        return -1
    }
    return ((w >> SHIFT) as integer) & 0xFF
}

export function (w: WaitStatus).signal() -> Signal {
    if not w.signaled() {
        return -1
    }
    return ((w & MASK) as Signal)
}

export function (w: WaitStatus).stop_signal() -> Signal {
    if not w.stopped() {
        return -1
    }
    return ((w >> SHIFT) as Signal) & 0xFF
}

export function (w: WaitStatus).trap_cause() -> integer {
    return -1
}

export function waitid(id_type: integer, id: integer, info: &Siginfo, options: integer, rusage: &Rusage) -> Error {
    return waitid_1(id_type, id, info, options)
}

function impl_wait4(pid: integer, wstatus: &WaitStatus, options: integer, rusage: &Rusage) -> (integer, Error) {
    let mutable wpid: integer = 0
    _ = wpid
    let mutable err: Error = nil
    _ = err
    runtime::enter_syscall()
    let (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_WAIT4 << 4), (pid as uintptr), ((wstatus as unsafe::Pointer) as uintptr), (options as uintptr), ((rusage as unsafe::Pointer) as uintptr))
    runtime::exit_syscall()
    wpid = (r0 as integer)
    if (r0 as int64) == -1 {
        err = errno_err2(e1, e2)
    }
    return (wpid, err)
}

//x:nosplit
extern function get_wait4_addr() -> &((pid: integer, wstatus: &WaitStatus, options: integer, rusage: &Rusage) -> (integer, Error))

export let wait4_2 = enter_wait4

function enter_wait4(pid: integer, wstatus: &WaitStatus, options: integer, rusage: &Rusage) -> (integer, Error) {
    let funcref = get_wait4_addr()
    if funcptrtest(get_zos_lib_vec() + (SYS_WAIT4 << 4), "") == 0 {
        *funcref = impl_wait4
    } else {
        *funcref = legacy_wait4
    }
    return (*funcref)(pid, wstatus, options, rusage)
}

function legacy_wait4(pid: integer, wstatus: &WaitStatus, options: integer, rusage: &Rusage) -> (integer, Error) {
    let mutable wpid: integer = 0
    _ = wpid
    let mutable err: Error = nil
    _ = err
    let status: C_int = 0
    (wpid, err) = waitpid(pid, &status, options)
    if wstatus != nil {
        *wstatus = (status as WaitStatus)
    }
    return (wpid, err)
}

export function gettimeofday(mutable tv: &Timeval) -> Error {
    let mutable err: Error = nil
    _ = err
    let tvz: Timeval_zos = Timeval_zos {}
    err = gettimeofday_1(&tvz)
    tv.sec = tvz.sec
    tv.usec = (tvz.usec as int64)
    return err
}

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

export function pipe(mutable p: [integer]) -> Error {
    let mutable err: Error = nil
    _ = err
    if p.length() != 2 {
        return EINVAL
    }
    let pp: [C_int; 2] = ([C_int; 2])::zero()
    err = pipe_1(&pp)
    p[0] = (pp[0] as integer)
    p[1] = (pp[1] as integer)
    return err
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

function valid_utimensat() -> boolean {
    if funcptrtest(get_zos_lib_vec() + (SYS_UTIMENSAT_A << 4), "") == 0 {
        {
            let (name, err) = get_le_func_name(get_zos_lib_vec() + (SYS_UTIMENSAT_A << 4))
            if err == nil {
                return name == "__utimensat_a"
            }
        }
    }
    return false
}

//x:nosplit
extern function get_utimes_nano_addr() -> &((path: string, ts: [Timespec]) -> Error)

export let utimes_nano_1 = enter_utimes_nano

function enter_utimes_nano(path: string, ts: [Timespec]) -> Error {
    let funcref = get_utimes_nano_addr()
    if valid_utimensat() {
        *funcref = utimes_nano_impl
    } else {
        *funcref = legacy_utimes_nano
    }
    return (*funcref)(path, ts)
}

function utimes_nano_impl(path: string, ts: [Timespec]) -> Error {
    if ts == nil {
        return utimensat_1(AT_FDCWD, path, nil, 0)
    }
    if ts.length() != 2 {
        return EINVAL
    }
    return utimensat_1(AT_FDCWD, path, (((&ts[0]) as unsafe::Pointer) as (&[Timespec; 2])), 0)
}

function legacy_utimes_nano(path: string, ts: [Timespec]) -> Error {
    if ts.length() != 2 {
        return EINVAL
    }
    let tv = ([Timeval; 2]) { nsec_to_timeval(timespec_to_nsec(ts[0])), nsec_to_timeval(timespec_to_nsec(ts[1])) }
    return utimes_1(path, (((&tv[0]) as unsafe::Pointer) as (&[Timeval; 2])))
}

//x:nosplit
extern function get_utimes_nano_at_addr() -> &((dirfd: integer, path: string, ts: [Timespec], flags: integer) -> Error)

export let utimes_nano_at_1 = enter_utimes_nano_at

function enter_utimes_nano_at(dirfd_1: integer, path: string, ts: [Timespec], flags: integer) -> Error {
    let funcref = get_utimes_nano_at_addr()
    if valid_utimensat() {
        *funcref = utimes_nano_at_impl
    } else {
        *funcref = legacy_utimes_nano_at
    }
    return (*funcref)(dirfd_1, path, ts, flags)
}

function utimes_nano_at_impl(dirfd_1: integer, path: string, ts: [Timespec], flags: integer) -> Error {
    if ts == nil {
        return utimensat_1(dirfd_1, path, nil, flags)
    }
    if ts.length() != 2 {
        return EINVAL
    }
    return utimensat_1(dirfd_1, path, (((&ts[0]) as unsafe::Pointer) as (&[Timespec; 2])), flags)
}

function legacy_utimes_nano_at(dirfd_1: integer, mutable path: string, mutable ts: [Timespec], flags: integer) -> Error {
    if path[0] != '/' {
        let (dir_path, err_1) = zos_fd_to_path(dirfd_1)
        if err_1 != nil {
            return err_1
        }
        path = dir_path + "/" + path
    }
    if flags == AT_SYMLINK_NOFOLLOW {
        if ts.length() != 2 {
            return EINVAL
        }
        if ts[0].nsec >= 5e8 {
            ts[0].sec += 1
        }
        ts[0].nsec = 0
        if ts[1].nsec >= 5e8 {
            ts[1].sec += 1
        }
        ts[1].nsec = 0
        let tv = ([Timeval]) { nsec_to_timeval(timespec_to_nsec(ts[0])), nsec_to_timeval(timespec_to_nsec(ts[1])) }
        return lutimes_1(path, tv)
    }
    return utimes_nano_1(path, ts)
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
    return any_to_sockaddr(0, &rsa)
}

// identifier constants
const NWM_HEADER_IDENTIFIER = 0xd5e6d4c8
const NWM_FILTER_IDENTIFIER = 0xd5e6d4c6
const NWM_TCP_CONN_IDENTIFIER = 0xd5e6d4c3
const NWM_REC_HEADER_IDENTIFIER = 0xd5e6d4d9
const NWM_IP_STATS_IDENTIFIER = 0xd5e6d4c9d7e2e340
const NWM_IPG_STATS_IDENTIFIER = 0xd5e6d4c9d7c7e2e3
const NWM_TCP_STATS_IDENTIFIER = 0xd5e6d4e3c3d7e2e3
const NWM_UDP_STATS_IDENTIFIER = 0xd5e6d4e4c4d7e2e3
const NWM_ICMPG_STATS_ENTRY = 0xd5e6d4c9c3d4d7c7
const NWM_ICMPT_STATS_ENTRY = 0xd5e6d4c9c3d4d7e3
// nwmHeader constants
const NWM_VERSION1 = 1
const NWM_VERSION2 = 2
const NWM_CURRENT_VER = 2
const NWM_TCP_CONN_TYPE = 1
const NWM_GLOBAL_STATS_TYPE = 14
// nwmFilter constants
const NWM_FILTER_LCL_ADDR_MASK = 0x20000000
const NWM_FILTER_SRC_ADDR_MASK = 0x20000000
const NWM_FILTER_LCL_PORT_MASK = 0x10000000
const NWM_FILTER_SRC_PORT_MASK = 0x10000000
// nwmConnEntry constants
const NWM_TCP_STATE_CLOSED = 1
const NWM_TCP_STATE_LISTEN = 2
const NWM_TCP_STATE_SYN_SENT = 3
const NWM_TCP_STATE_SYN_RCVD = 4
const NWM_TCP_STATE_ESTAB = 5
const NWM_TCP_STATE_FIN_WAIT1 = 6
const NWM_TCP_STATE_FIN_WAIT2 = 7
const NWM_TCP_STATE_CLOS_WAIT = 8
const NWM_TCP_STATE_LAST_ACK = 9
const NWM_TCP_STATE_CLOSING = 10
const NWM_TCP_STATE_TIME_WAIT = 11
const NWM_TCP_STATE_DELET_TCB = 12
// Existing constants on linux
export const BPF_TCP_CLOSE = 1
export const BPF_TCP_LISTEN = 2
export const BPF_TCP_SYN_SENT = 3
export const BPF_TCP_SYN_RECV = 4
export const BPF_TCP_ESTABLISHED = 5
export const BPF_TCP_FIN_WAIT1 = 6
export const BPF_TCP_FIN_WAIT2 = 7
export const BPF_TCP_CLOSE_WAIT = 8
export const BPF_TCP_LAST_ACK = 9
export const BPF_TCP_CLOSING = 10
export const BPF_TCP_TIME_WAIT = 11
export const BPF_TCP_NEW_SYN_RECV = -1
export const BPF_TCP_MAX_STATES = -2

struct NwmTriplet {
    offset: uint32,
    length: uint32,
    number: uint32,
}

struct NwmQuadruplet {
    offset: uint32,
    length: uint32,
    number: uint32,
    match: uint32,
}

struct NwmHeader {
    ident: uint32,
    length: uint32,
    version: uint16,
    nwm_type: uint16,
    bytes_needed: uint32,
    options: uint32,
    _: [byte; 16],
    input_desc: NwmTriplet,
    output_desc: NwmQuadruplet,
}

struct NwmFilter {
    ident: uint32,
    flags: uint32,
    resource_name: [byte; 8],
    resource_id: uint32,
    listener_id: uint32,
    local: [byte; 28],
    remote: [byte; 28],
    _: uint16,
    __1: uint16,
    asid: uint16,
    __2: [byte; 2],
    tn_lu_name: [byte; 8],
    tn_mon_grp: uint32,
    tn_appl: [byte; 8],
    appl_data: [byte; 40],
    n_interface: [byte; 16],
    d_vipa: [byte; 16],
    d_vipa_pfx: uint16,
    d_vipa_port: uint16,
    d_vipa_family: byte,
    __3: [byte; 3],
    dest_xcf: [byte; 16],
    dest_xcf_pfx: uint16,
    dest_xcf_family: byte,
    __4: [byte; 1],
    targ_ip: [byte; 16],
    targ_ip_pfx: uint16,
    targ_ip_family: byte,
    __5: [byte; 1],
    __6: [byte; 20],
}

struct NwmRecHeader {
    ident: uint32,
    length: uint32,
    number: byte,
    _: [byte; 3],
}

struct NwmTCPStatsEntry {
    ident: uint64,
    curr_estab: uint32,
    active_opened: uint32,
    passive_opened: uint32,
    conn_closed: uint32,
    estab_resets: uint32,
    attempt_fails: uint32,
    passive_drops: uint32,
    time_wait_reused: uint32,
    in_segs: uint64,
    predict_ack: uint32,
    predict_data: uint32,
    in_dup_ack: uint32,
    in_bad_sum: uint32,
    in_bad_len: uint32,
    in_short: uint32,
    in_disc_old_time: uint32,
    in_all_before_win: uint32,
    in_some_before_win: uint32,
    in_all_after_win: uint32,
    in_some_after_win: uint32,
    in_out_of_order: uint32,
    in_after_close: uint32,
    in_win_probes: uint32,
    in_win_updates: uint32,
    out_win_updates: uint32,
    out_segs: uint64,
    out_delay_acks: uint32,
    out_rsts: uint32,
    retrans_segs: uint32,
    retrans_timeouts: uint32,
    retrans_drops: uint32,
    pmtu_retrans: uint32,
    pmtu_errors: uint32,
    out_win_probes: uint32,
    probe_drops: uint32,
    keep_alive_probes: uint32,
    keep_alive_drops: uint32,
    finwait2_drops: uint32,
    accept_count: uint64,
    in_bulk_q_segs: uint64,
    in_discards: uint64,
    conn_floods: uint32,
    conn_stalls: uint32,
    cfg_ephem_def: uint16,
    ephem_in_use: uint16,
    ephem_hi_water: uint16,
    flags: byte,
    _: [byte; 1],
    ephem_exhaust: uint32,
    smc_r_curr_estab_lnks: uint32,
    smc_r_lnk_act_time_out: uint32,
    smc_r_act_lnk_opened: uint32,
    smc_r_pas_lnk_opened: uint32,
    smc_r_lnks_closed: uint32,
    smc_r_curr_estab: uint32,
    smc_r_active_opened: uint32,
    smc_r_passive_opened: uint32,
    smc_r_conn_closed: uint32,
    smc_r_in_segs: uint64,
    smc_r_out_segs: uint64,
    smc_r_in_rsts: uint32,
    smc_r_out_rsts: uint32,
    smc_d_curr_estab_lnks: uint32,
    smc_d_act_lnk_opened: uint32,
    smc_d_pas_lnk_opened: uint32,
    smc_d_lnks_closed: uint32,
    smc_d_curr_estab: uint32,
    smc_d_active_opened: uint32,
    smc_d_passive_opened: uint32,
    smc_d_conn_closed: uint32,
    smc_d_in_segs: uint64,
    smc_d_out_segs: uint64,
    smc_d_in_rsts: uint32,
    smc_d_out_rsts: uint32,
}

struct NwmConnEntry {
    ident: uint32,
    local: [byte; 28],
    remote: [byte; 28],
    start_time: [byte; 8],
    last_activity: [byte; 8],
    bytes_in: [byte; 8],
    bytes_out: [byte; 8],
    in_segs: [byte; 8],
    out_segs: [byte; 8],
    state: uint16,
    active_open: byte,
    flag01: byte,
    out_buffered: uint32,
    in_buffered: uint32,
    max_snd_wnd: uint32,
    re_xmt_count: uint32,
    congestion_wnd: uint32,
    ss_thresh: uint32,
    round_trip_time: uint32,
    round_trip_var: uint32,
    send_mss: uint32,
    snd_wnd: uint32,
    rcv_buf_size: uint32,
    snd_buf_size: uint32,
    out_of_order_count: uint32,
    lcl0_window_count: uint32,
    rmt0_window_count: uint32,
    dupacks: uint32,
    flag02: byte,
    sock_opt6_cont: byte,
    asid: uint16,
    resource_name: [byte; 8],
    resource_id: uint32,
    subtask: uint32,
    sock_opt: byte,
    sock_opt6: byte,
    cluster_conn_flag: byte,
    proto: byte,
    target_appl: [byte; 8],
    lu_name: [byte; 8],
    client_user_id: [byte; 8],
    log_mode: [byte; 8],
    time_stamp: uint32,
    time_stamp_age: uint32,
    server_resource_id: uint32,
    intf_name: [byte; 16],
    ttls_stat_pol: byte,
    ttls_stat_conn: byte,
    ttls_ssl_prot: uint16,
    ttls_neg_ciph: [byte; 2],
    ttls_sec_type: byte,
    ttls_fips140_mode: byte,
    ttls_user_id: [byte; 8],
    appl_data: [byte; 40],
    in_oldest_time: [byte; 8],
    out_oldest_time: [byte; 8],
    tcp_trusted_partner: byte,
    _: [byte; 3],
    bulk_data_intf_name: [byte; 16],
    ttls_neg_ciph4: [byte; 4],
    smc_reason: uint32,
    lcl_smc_link_id: uint32,
    rmt_smc_link_id: uint32,
    smc_status: byte,
    smc_flags: byte,
    __1: [byte; 2],
    rcv_wnd: uint32,
    lcl_smc_buf_sz: uint32,
    rmt_smc_buf_sz: uint32,
    ttls_sess_id: [byte; 32],
    ttls_sess_id_len: int16,
    __2: [byte; 1],
    smc_d_status: byte,
    smc_d_reason: uint32,
}

let mutable svc_name_table: [[byte]] = ([[byte]]) { ("\xc5\xe9\xc2\xd5\xd4\xc9\xc6\xf4" as [byte]) }

const SVC_EZBNMIF4 = 0

export function getsockopt_tcp_info(fd: integer, level: integer, opt: integer) -> (&TCPInfo, Error) {
    let jobname = ("\x5c\x40\x40\x40\x40\x40\x40\x40" as [byte])
    let mutable response_buffer = ([byte; 4096]) { 0 }
    let mutable buffer_alet: uint32 = 0
    let mutable reason_code: uint32 = 0
    let mutable buffer_len: int32 = 4096
    let mutable return_value: int32 = 0
    let mutable return_code: int32 = 0
    let mutable dsa = ([uint64; 18]) { 0 }
    let mutable argv: [unsafe::Pointer; 7] = ([unsafe::Pointer; 7])::zero()
    argv[0] = ((&jobname[0]) as unsafe::Pointer)
    argv[1] = ((&response_buffer[0]) as unsafe::Pointer)
    argv[2] = ((&buffer_alet) as unsafe::Pointer)
    argv[3] = ((&buffer_len) as unsafe::Pointer)
    argv[4] = ((&return_value) as unsafe::Pointer)
    argv[5] = ((&return_code) as unsafe::Pointer)
    argv[6] = ((&reason_code) as unsafe::Pointer)
    let mutable request = (((&response_buffer[0]) as unsafe::Pointer) as (&struct { header: NwmHeader, filter: NwmFilter }))
    let ezbnmif4 = svc_load(&svc_name_table[SVC_EZBNMIF4][0])
    if ezbnmif4 == nil {
        return (nil, errno_err(EINVAL))
    }
    request.header.ident = NWM_HEADER_IDENTIFIER
    request.header.length = (unsafe::sizeof(request.header) as uint32)
    request.header.version = NWM_CURRENT_VER
    request.header.nwm_type = NWM_GLOBAL_STATS_TYPE
    request.header.options = 0x80000000
    svc_call(ezbnmif4, &argv[0], &dsa[0])
    if (return_code != 0) or (request.header.output_desc.offset == 0) {
        return (nil, errno_err(EINVAL))
    }
    let rec_header = (((&response_buffer[request.header.output_desc.offset]) as unsafe::Pointer) as (&NwmRecHeader))
    if rec_header.ident != NWM_REC_HEADER_IDENTIFIER {
        return (nil, errno_err(EINVAL))
    }
    let mutable sections: [&uint64] = nil
    let mutable section_desc: &NwmTriplet = (((&response_buffer[0]) as unsafe::Pointer) as (&NwmTriplet))
    {
        let mutable i = (0 as uint32)
        while i < (rec_header.number as uint32) {
            let mutable offset = request.header.output_desc.offset + (unsafe::sizeof(*rec_header) as uint32) + (i * (unsafe::sizeof(*section_desc) as uint32))
            section_desc = (((&response_buffer[offset]) as unsafe::Pointer) as (&NwmTriplet))
            {
                let mutable j = (0 as uint32)
                while j < section_desc.number {
                    offset = request.header.output_desc.offset + section_desc.offset + (j * section_desc.length)
                    sections = sections.appending((((&response_buffer[offset]) as unsafe::Pointer) as (&uint64)))
                    j += 1
                }
            }
            i += 1
        }
    }
    let mutable tcp_stats: &NwmTCPStatsEntry = nil
    for ptr in sections {
        when *ptr is {
            NWM_TCP_STATS_IDENTIFIER => {
                if tcp_stats != nil {
                    return (nil, errno_err(EINVAL))
                }
                tcp_stats = ((ptr as unsafe::Pointer) as (&NwmTCPStatsEntry))
            }
            NWM_IP_STATS_IDENTIFIER => {
            }
            NWM_IPG_STATS_IDENTIFIER => {
            }
            NWM_UDP_STATS_IDENTIFIER => {
            }
            NWM_ICMPG_STATS_ENTRY => {
            }
            NWM_ICMPT_STATS_ENTRY => {
            }
            _ => {
                return (nil, errno_err(EINVAL))
            }
        }
    }
    if tcp_stats == nil {
        return (nil, errno_err(EINVAL))
    }
    response_buffer = ([byte; 4096]) { 0 }
    dsa = ([uint64; 18]) { 0 }
    (buffer_alet, reason_code) = (0, 0)
    (buffer_len, return_value, return_code) = (4096, 0, 0)
    let mutable nameptr = (((0x21c as uintptr) as unsafe::Pointer) as (&uint32))
    nameptr = ((((*nameptr + 12) as uintptr) as unsafe::Pointer) as (&uint32))
    argv[0] = (((*nameptr) as uintptr) as unsafe::Pointer)
    request.header.ident = NWM_HEADER_IDENTIFIER
    request.header.length = (unsafe::sizeof(request.header) as uint32)
    request.header.version = NWM_CURRENT_VER
    request.header.nwm_type = NWM_TCP_CONN_TYPE
    request.header.options = 0x80000000
    request.filter.ident = NWM_FILTER_IDENTIFIER
    let local_sockaddr: RawSockaddrAny = RawSockaddrAny {}
    let socklen = (SIZEOF_SOCKADDR_ANY as Socklen)
    let err = getsockname_1(fd, &local_sockaddr, &socklen)
    if err != nil {
        return (nil, errno_err(EINVAL))
    }
    if local_sockaddr.addr.family == AF_INET {
        let local_sockaddr_1 = (((&local_sockaddr.addr) as unsafe::Pointer) as (&RawSockaddrInet4))
        let mutable local_sock_filter = (((&request.filter.local[0]) as unsafe::Pointer) as (&RawSockaddrInet4))
        local_sock_filter.family = AF_INET
        let mutable i_1: integer = 0
        {
            i_1 = 0
            while i_1 < 4 {
                if local_sockaddr_1.addr[i_1] != 0 {
                    break
                }
                i_1 += 1
            }
        }
        if i_1 != 4 {
            request.filter.flags |= NWM_FILTER_LCL_ADDR_MASK
            {
                i_1 = 0
                while i_1 < 4 {
                    local_sock_filter.addr[i_1] = local_sockaddr_1.addr[i_1]
                    i_1 += 1
                }
            }
        }
        if local_sockaddr_1.port != 0 {
            request.filter.flags |= NWM_FILTER_LCL_PORT_MASK
            local_sock_filter.port = local_sockaddr_1.port
        }
    } else if local_sockaddr.addr.family == AF_INET6 {
        let local_sockaddr_2 = (((&local_sockaddr.addr) as unsafe::Pointer) as (&RawSockaddrInet6))
        let mutable local_sock_filter_1 = (((&request.filter.local[0]) as unsafe::Pointer) as (&RawSockaddrInet6))
        local_sock_filter_1.family = AF_INET6
        let mutable i_2: integer = 0
        {
            i_2 = 0
            while i_2 < 16 {
                if local_sockaddr_2.addr[i_2] != 0 {
                    break
                }
                i_2 += 1
            }
        }
        if i_2 != 16 {
            request.filter.flags |= NWM_FILTER_LCL_ADDR_MASK
            {
                i_2 = 0
                while i_2 < 16 {
                    local_sock_filter_1.addr[i_2] = local_sockaddr_2.addr[i_2]
                    i_2 += 1
                }
            }
        }
        if local_sockaddr_2.port != 0 {
            request.filter.flags |= NWM_FILTER_LCL_PORT_MASK
            local_sock_filter_1.port = local_sockaddr_2.port
        }
    }
    svc_call(ezbnmif4, &argv[0], &dsa[0])
    if (return_code != 0) or (request.header.output_desc.offset == 0) {
        return (nil, errno_err(EINVAL))
    }
    let conn = (((&response_buffer[request.header.output_desc.offset]) as unsafe::Pointer) as (&NwmConnEntry))
    if conn.ident != NWM_TCP_CONN_IDENTIFIER {
        return (nil, errno_err(EINVAL))
    }
    let mutable tcpinfo: TCPInfo = TCPInfo {}
    tcpinfo.state = (conn.state as uint8)
    tcpinfo.ca_state = 0
    tcpinfo.retransmits = (tcp_stats.retrans_segs as uint8)
    tcpinfo.probes = (tcp_stats.out_win_probes as uint8)
    tcpinfo.backoff = 0
    tcpinfo.options = 0
    tcpinfo.rto = tcp_stats.retrans_timeouts
    tcpinfo.ato = tcp_stats.out_delay_acks
    tcpinfo.snd_mss = conn.send_mss
    tcpinfo.rcv_mss = conn.send_mss
    tcpinfo.unacked = 0
    tcpinfo.sacked = 0
    tcpinfo.lost = 0
    tcpinfo.retrans = conn.re_xmt_count
    tcpinfo.fackets = 0
    tcpinfo.last_data_sent = ((*(((&conn.last_activity[0]) as unsafe::Pointer) as (&uint64))) as uint32)
    tcpinfo.last_ack_sent = ((*(((&conn.out_oldest_time[0]) as unsafe::Pointer) as (&uint64))) as uint32)
    tcpinfo.last_data_recv = ((*(((&conn.in_oldest_time[0]) as unsafe::Pointer) as (&uint64))) as uint32)
    tcpinfo.last_ack_recv = ((*(((&conn.in_oldest_time[0]) as unsafe::Pointer) as (&uint64))) as uint32)
    tcpinfo.pmtu = conn.send_mss
    tcpinfo.rcv_ssthresh = conn.ss_thresh
    tcpinfo.rtt = conn.round_trip_time
    tcpinfo.rttvar = conn.round_trip_var
    tcpinfo.snd_ssthresh = conn.ss_thresh
    tcpinfo.snd_cwnd = conn.congestion_wnd
    tcpinfo.advmss = conn.send_mss
    tcpinfo.reordering = 0
    tcpinfo.rcv_rtt = conn.round_trip_time
    tcpinfo.rcv_space = conn.send_mss
    tcpinfo.total_retrans = conn.re_xmt_count
    svc_unload(&svc_name_table[SVC_EZBNMIF4][0], ezbnmif4)
    return (&tcpinfo, nil)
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

export function recvmsg(fd: integer, p: [byte], oob: [byte], flags: integer) -> (integer, integer, integer, Sockaddr, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable oobn: integer = 0
    _ = oobn
    let mutable recvflags: integer = 0
    _ = recvflags
    let mutable from: Sockaddr = nil
    _ = from
    let mutable err: Error = nil
    _ = err
    let mutable msg: Msghdr = Msghdr {}
    let rsa: RawSockaddrAny = RawSockaddrAny {}
    msg.name = (((&rsa) as unsafe::Pointer) as (&byte))
    msg.namelen = SIZEOF_SOCKADDR_ANY
    let mutable iov: Iovec = Iovec {}
    if p.length() > 0 {
        iov.base = (((&p[0]) as unsafe::Pointer) as (&byte))
        iov.set_len(p.length())
    }
    let dummy: byte = 0
    if oob.length() > 0 {
        if p.length() == 0 {
            iov.base = &dummy
            iov.set_len(1)
        }
        msg.control = (((&oob[0]) as unsafe::Pointer) as (&byte))
        msg.set_controllen(oob.length())
    }
    msg.iov = &iov
    msg.iovlen = 1
    {
        (n, err) = recvmsg_1(fd, &msg, flags)
        if err != nil {
            return (n, oobn, recvflags, from, err)
        }
    }
    oobn = (msg.controllen as integer)
    recvflags = (msg.flags as integer)
    if rsa.addr.family != AF_UNSPEC {
        (from, err) = any_to_sockaddr(0, &rsa)
    }
    return (n, oobn, recvflags, from, err)
}

export function sendmsg(fd: integer, p: [byte], oob: [byte], to: Sockaddr, flags: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    (_, err) = sendmsg_n(fd, p, oob, to, flags)
    return err
}

export function sendmsg_n(fd: integer, p: [byte], oob: [byte], to: Sockaddr, flags: integer) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    let mutable ptr: unsafe::Pointer = nil
    let mutable salen: Socklen = 0
    if to != nil {
        let mutable err_1: Error = nil
        (ptr, salen, err_1) = to.sockaddr()
        if err_1 != nil {
            return (0, err_1)
        }
    }
    let mutable msg: Msghdr = Msghdr {}
    msg.name = ((ptr as unsafe::Pointer) as (&byte))
    msg.namelen = (salen as int32)
    let mutable iov: Iovec = Iovec {}
    if p.length() > 0 {
        iov.base = (((&p[0]) as unsafe::Pointer) as (&byte))
        iov.set_len(p.length())
    }
    let dummy: byte = 0
    if oob.length() > 0 {
        if p.length() == 0 {
            iov.base = &dummy
            iov.set_len(1)
        }
        msg.control = (((&oob[0]) as unsafe::Pointer) as (&byte))
        msg.set_controllen(oob.length())
    }
    msg.iov = &iov
    msg.iovlen = 1
    {
        (n, err) = sendmsg_1(fd, &msg, flags)
        if err != nil {
            return (0, err)
        }
    }
    if (oob.length() > 0) and (p.length() == 0) {
        n = 0
    }
    return (n, nil)
}

export function opendir(name: string) -> (uintptr, Error) {
    let (p, mutable err) = byte_ptr_from_string(name)
    if err != nil {
        return (0, err)
    }
    err = nil
    runtime::enter_syscall()
    let (dir, e2, e1) = call_le_func_with_ptr_return(get_zos_lib_vec() + (SYS_OPENDIR_A << 4), ((p as unsafe::Pointer) as uintptr))
    runtime::exit_syscall()
    runtime::keep_alive((p as unsafe::Pointer))
    if dir == 0 {
        err = errno_err2(e1, e2)
    }
    return (dir, err)
}

// clearsyscall.Errno resets the errno value to 0.
extern function clear_errno()

export function closedir(dir: uintptr) -> Error {
    runtime::enter_syscall()
    let (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_CLOSEDIR << 4), dir)
    runtime::exit_syscall()
    if r0 != 0 {
        return errno_err2(e1, e2)
    }
    return nil
}

export function seekdir(dir: uintptr, pos: integer) {
    runtime::enter_syscall()
    call_le_func_with_err(get_zos_lib_vec() + (SYS_SEEKDIR << 4), dir, (pos as uintptr))
    runtime::exit_syscall()
}

export function telldir(dir: uintptr) -> (integer, Error) {
    let (p, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_TELLDIR << 4), dir)
    let pos = (p as integer)
    if (p as int64) == -1 {
        return (pos, errno_err2(e1, e2))
    }
    return (pos, nil)
}

// FcntlFlock performs a fcntl syscall for the F_GETLK, F_SETLK or F_SETLKW command.
export function fcntl_flock(fd: uintptr, cmd: integer, mutable lk: &Flock_t) -> Error {
    let flock: [byte; 24] = ([byte; 24])::zero()
    *(((&flock[0]) as unsafe::Pointer) as (&int16)) = lk.type
    *(((&flock[2]) as unsafe::Pointer) as (&int16)) = lk.whence
    *(((&flock[4]) as unsafe::Pointer) as (&int64)) = lk.start
    *(((&flock[12]) as unsafe::Pointer) as (&int64)) = lk.len
    *(((&flock[20]) as unsafe::Pointer) as (&int32)) = lk.pid
    runtime::enter_syscall()
    let (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_FCNTL << 4), fd, (cmd as uintptr), (((&flock) as unsafe::Pointer) as uintptr))
    runtime::exit_syscall()
    lk.type = *(((&flock[0]) as unsafe::Pointer) as (&int16))
    lk.whence = *(((&flock[2]) as unsafe::Pointer) as (&int16))
    lk.start = *(((&flock[4]) as unsafe::Pointer) as (&int64))
    lk.len = *(((&flock[12]) as unsafe::Pointer) as (&int64))
    lk.pid = *(((&flock[20]) as unsafe::Pointer) as (&int32))
    if r0 == 0 {
        return nil
    }
    return errno_err2(e1, e2)
}

function impl_flock(fd: integer, how: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    runtime::enter_syscall()
    let (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_FLOCK << 4), (fd as uintptr), (how as uintptr))
    runtime::exit_syscall()
    if (r0 as int64) == -1 {
        err = errno_err2(e1, e2)
    }
    return err
}

//x:nosplit
extern function get_flock_addr() -> &((fd: integer, how: integer) -> Error)

export let flock_1 = enter_flock

function valid_flock(fp: uintptr) -> boolean {
    if funcptrtest(get_zos_lib_vec() + (SYS_FLOCK << 4), "") == 0 {
        {
            let (name, err) = get_le_func_name(get_zos_lib_vec() + (SYS_FLOCK << 4))
            if err == nil {
                return name == "flock"
            }
        }
    }
    return false
}

function enter_flock(fd: integer, how: integer) -> Error {
    let funcref = get_flock_addr()
    if valid_flock(get_zos_lib_vec() + (SYS_FLOCK << 4)) {
        *funcref = impl_flock
    } else {
        *funcref = legacy_flock
    }
    return (*funcref)(fd, how)
}

function legacy_flock(fd: integer, how: integer) -> Error {
    let mutable flock_type: int16 = 0
    let mutable fcntl_cmd: integer = 0
    when how is {
        (LOCK_SH | LOCK_NB) => {
            flock_type = F_RDLCK
            fcntl_cmd = F_SETLK
        }
        (LOCK_EX | LOCK_NB) => {
            flock_type = F_WRLCK
            fcntl_cmd = F_SETLK
        }
        LOCK_EX => {
            flock_type = F_WRLCK
            fcntl_cmd = F_SETLKW
        }
        LOCK_UN => {
            flock_type = F_UNLCK
            fcntl_cmd = F_SETLKW
        }
        _ => {
        }
    }
    let flock = Flock_t { type: (flock_type as int16), whence: (0 as int16), start: (0 as int64), len: (0 as int64), pid: (getppid() as int32) }
    let err = fcntl_flock((fd as uintptr), fcntl_cmd, &flock)
    return err
}

export function mlock(b: [byte]) -> Error {
    let mutable err: Error = nil
    _ = err
    runtime::enter_syscall()
    let (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_MLOCKALL_1 << 4), BPX_NONSWAP)
    runtime::exit_syscall()
    if r0 != 0 {
        err = errno_err2(e1, e2)
    }
    return err
}

export function mlock2(b: [byte], flags: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    runtime::enter_syscall()
    let (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_MLOCKALL_1 << 4), BPX_NONSWAP)
    runtime::exit_syscall()
    if r0 != 0 {
        err = errno_err2(e1, e2)
    }
    return err
}

export function mlockall(flags: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    runtime::enter_syscall()
    let (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_MLOCKALL_1 << 4), BPX_NONSWAP)
    runtime::exit_syscall()
    if r0 != 0 {
        err = errno_err2(e1, e2)
    }
    return err
}

export function munlock(b: [byte]) -> Error {
    let mutable err: Error = nil
    _ = err
    runtime::enter_syscall()
    let (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_MLOCKALL_1 << 4), BPX_SWAP)
    runtime::exit_syscall()
    if r0 != 0 {
        err = errno_err2(e1, e2)
    }
    return err
}

export function munlockall() -> Error {
    let mutable err: Error = nil
    _ = err
    runtime::enter_syscall()
    let (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_MLOCKALL_1 << 4), BPX_SWAP)
    runtime::exit_syscall()
    if r0 != 0 {
        err = errno_err2(e1, e2)
    }
    return err
}

export function clock_gettime(clockid: int32, mutable ts: &Timespec) -> Error {
    let ticks_per_sec: uint32 = 100
    let nsec_per_sec: int64 = 1000000000
    if ts == nil {
        return EFAULT
    }
    if (clockid == CLOCK_REALTIME) or (clockid == CLOCK_MONOTONIC) {
        let nanotime: int64 = runtime::nanotime1()
        ts.sec = nanotime / nsec_per_sec
        ts.nsec = nanotime % nsec_per_sec
    } else if (clockid == CLOCK_PROCESS_CPUTIME_ID) or (clockid == CLOCK_THREAD_CPUTIME_ID) {
        let tm: Tms = Tms {}
        let (_, err) = times(&tm)
        if err != nil {
            return EFAULT
        }
        ts.sec = ((tm.utime / ticks_per_sec) as int64)
        ts.nsec = ((tm.utime as int64) * nsec_per_sec) / (ticks_per_sec as int64)
    } else {
        return EINVAL
    }
    return nil
}

//x:nosplit
extern function get_chtag_addr() -> &((path: string, ccsid: uint64, textbit: uint64) -> Error)

export let chtag = enter_chtag

function enter_chtag(path: string, ccsid: uint64, textbit: uint64) -> Error {
    let funcref = get_chtag_addr()
    if valid_setxattr() {
        *funcref = impl_chtag
    } else {
        *funcref = legacy_chtag
    }
    return (*funcref)(path, ccsid, textbit)
}

function legacy_chtag(path: string, ccsid: uint64, textbit: uint64) -> Error {
    let tag = (ccsid << 16) | (textbit << 15)
    let tag_buff: [byte; 8] = ([byte; 8])::zero()
    decode_data(tag_buff[..], 8, tag)
    return setxattr_2(path, "filetag", tag_buff[..], XATTR_REPLACE)
}

function impl_chtag(path: string, ccsid: uint64, textbit: uint64) -> Error {
    let tag = (ccsid << 16) | (textbit << 15)
    let tag_buff: [byte; 4] = ([byte; 4])::zero()
    decode_data(tag_buff[..], 4, tag)
    return setxattr_2(path, "system.filetag", tag_buff[..], XATTR_REPLACE)
}

//x:nosplit
extern function get_nanosleep_addr() -> &((time: &Timespec, leftover: &Timespec) -> Error)

export let nanosleep_1 = enter_nanosleep

function enter_nanosleep(time_1: &Timespec, leftover: &Timespec) -> Error {
    let funcref = get_nanosleep_addr()
    if funcptrtest(get_zos_lib_vec() + (SYS_NANOSLEEP << 4), "") == 0 {
        *funcref = impl_nanosleep
    } else {
        *funcref = legacy_nanosleep
    }
    return (*funcref)(time_1, leftover)
}

function impl_nanosleep(time_1: &Timespec, leftover: &Timespec) -> Error {
    runtime::enter_syscall()
    let (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_NANOSLEEP << 4), ((time_1 as unsafe::Pointer) as uintptr), ((leftover as unsafe::Pointer) as uintptr))
    runtime::exit_syscall()
    if (r0 as int64) == -1 {
        return errno_err2(e1, e2)
    }
    return nil
}

function legacy_nanosleep(time_1: &Timespec, mutable leftover: &Timespec) -> Error {
    let t0 = runtime::nanotime1()
    let secrem: uint32 = 0
    let nsecrem: uint32 = 0
    let total = (time_1.sec * 1000000000) + time_1.nsec
    let mutable elapsed = runtime::nanotime1() - t0
    let mutable rv: int32 = 0
    let mutable rc: int32 = 0
    let mutable err: Error = nil
    while (total - elapsed) > 1000000000 {
        (rv, rc, _) = bpx_cond_timed_wait((1 as uint32), (0 as uint32), (CW_CONDVAR as uint32), &secrem, &nsecrem)
        if (rv != 0) and (rc != 112) {
            if (leftover != nil) and (rc == 120) {
                leftover.sec = (secrem as int64)
                leftover.nsec = (nsecrem as int64)
            }
            err = (rc as Errno)
            return err
        }
        elapsed = runtime::nanotime1() - t0
    }
    if total > elapsed {
        (rv, rc, _) = bpx_cond_timed_wait((0 as uint32), ((total - elapsed) as uint32), (CW_CONDVAR as uint32), &secrem, &nsecrem)
    }
    if (leftover != nil) and (rc == 120) {
        leftover.sec = (secrem as int64)
        leftover.nsec = (nsecrem as int64)
    }
    if (rv != 0) and (rc != 112) {
        err = (rc as Errno)
    }
    return err
}

export let stdin = 0
export let stdout = 1
export let stderr = 2

// Do the interface allocations only once for common
// Errno values.
let err_eagain: Error = syscall_pkg::EAGAIN
let err_einval: Error = syscall_pkg::EINVAL
let err_enoent: Error = syscall_pkg::ENOENT

export let mutable zos_trace_level: integer

export let mutable zos_tracefile: &os::File

let mutable signal_name_map_once: sync_pkg::Once
let mutable signal_name_map: {string: syscall_pkg::Signal}

// errnoErr returns common boxed Errno values, to prevent
// allocations at runtime.
function errno_err(e: Errno) -> Error {
    when e is {
        0 => {
            return nil
        }
        EAGAIN => {
            return err_eagain
        }
        EINVAL => {
            return err_einval
        }
        ENOENT => {
            return err_enoent
        }
    }
    return e
}

let mutable reg: &regexp::Regexp

// enhanced with zos specific errno2
function errno_err2(e: Errno, e2: uintptr) -> Error {
    when e is {
        0 => {
            return nil
        }
        EAGAIN => {
            return err_eagain
        }
    }
    if zos_trace_level > 0 {
        let mutable name: string = ""
        if reg == nil {
            reg = regexp::must_compile("(^unix\\.[^/]+$|.*\\/unix\\.[^/]+$)")
        }
        let mutable i = 1
        let (mutable pc, mutable file, mutable line, mutable ok) = runtime::caller(i)
        if ok {
            name = runtime::func_for_pc(pc).name()
        }
        while ok and reg.match_string(runtime::func_for_pc(pc).name()) {
            i += 1
            (pc, file, line, ok) = runtime::caller(i)
        }
        if ok {
            if zos_tracefile == nil {
                zos_console_printf("From %s:%d\n", file, line)
                zos_console_printf("%s: %s (errno2=0x%x)\n", name, e.error(), e2)
            } else {
                fmt::fprintf(zos_tracefile, "From %s:%d\n", file, line)
                fmt::fprintf(zos_tracefile, "%s: %s (errno2=0x%x)\n", name, e.error(), e2)
            }
        } else {
            if zos_tracefile == nil {
                zos_console_printf("%s (errno2=0x%x)\n", e.error(), e2)
            } else {
                fmt::fprintf(zos_tracefile, "%s (errno2=0x%x)\n", e.error(), e2)
            }
        }
    }
    return e
}

// ErrnoName returns the error name for error number e.
export function errno_name(e: Errno) -> string {
    let i_1 = sort::search(error_list.length(), function(i: integer) -> boolean {
        return error_list[i].num >= e
    })
    if (i_1 < error_list.length()) and (error_list[i_1].num == e) {
        return error_list[i_1].name
    }
    return ""
}

// SignalName returns the signal name for signal number s.
export function signal_name(s: syscall_pkg::Signal) -> string {
    let i_1 = sort::search(signal_list.length(), function(i: integer) -> boolean {
        return signal_list[i].num >= s
    })
    if (i_1 < signal_list.length()) and (signal_list[i_1].num == s) {
        return signal_list[i_1].name
    }
    return ""
}

// SignalNum returns the syscall.Signal for signal named s,
// or 0 if a signal with such name is not found.
// The signal name should start with "SIG".
export function signal_num(s: string) -> syscall_pkg::Signal {
    signal_name_map_once.do(function() {
        signal_name_map = ({string: syscall_pkg::Signal})::with_capacity(signal_list.length())
        for signal in signal_list {
            signal_name_map[signal.name] = signal.num
        }
    })
    return signal_name_map[s]
}

// clen returns the index of the first NULL byte in n or len(n) if n contains no NULL byte.
function clen(n: [byte]) -> integer {
    let mutable i = bytes::index_byte(n, 0)
    if i == -1 {
        i = n.length()
    }
    return i
}

struct Mmapper {
    export sync_pkg::Mutex,
    active: {&byte: [byte]},
    mmap_field: (addr: uintptr, length: uintptr, prot: integer, flags: integer, fd: integer, offset: int64) -> (uintptr, Error),
    munmap_field: (addr: uintptr, length: uintptr) -> Error,
}

export function (mutable m: &Mmapper).mmap(fd: integer, offset: int64, length: integer, prot: integer, mutable flags: integer) -> ([byte], Error) {
    if length <= 0 {
        return (nil, EINVAL)
    }
    flags |= MAP64
    let (addr, errno) = m.mmap_field(0, (length as uintptr), prot, flags, fd, offset)
    if errno != nil {
        return (nil, errno)
    }
    let sl = struct { addr: uintptr, len: integer, cap: integer } { addr: addr, len: length, cap: length }
    let b = *(((&sl) as unsafe::Pointer) as (&[byte]))
    let p = &b[b.capacity() - 1]
    m.lock()
    defer m.unlock()
    m.active[p] = b
    return (b, nil)
}

export function (m: &Mmapper).munmap(data: [byte]) -> Error {
    if (data.length() == 0) or (data.length() != data.capacity()) {
        return EINVAL
    }
    let p = &data[data.capacity() - 1]
    m.lock()
    defer m.unlock()
    let b = m.active[p]
    if (b == nil) or (&b[0] != &data[0]) {
        return EINVAL
    }
    {
        let errno = m.munmap_field((((&b[0]) as unsafe::Pointer) as uintptr), (b.length() as uintptr))
        if errno != nil {
            return errno
        }
    }
    m.active.remove(p)
    return nil
}

export function read(fd: integer, p: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    (n, err) = read_1(fd, p)
    if RACEENABLED {
        if n > 0 {
            race_write_range(((&p[0]) as unsafe::Pointer), n)
        }
        if err == nil {
            race_acquire(((&io_sync) as unsafe::Pointer))
        }
    }
    return (n, err)
}

export function write(fd: integer, p: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    if RACEENABLED {
        race_release_merge(((&io_sync) as unsafe::Pointer))
    }
    (n, err) = write_1(fd, p)
    if RACEENABLED and (n > 0) {
        race_read_range(((&p[0]) as unsafe::Pointer), n)
    }
    return (n, err)
}

// For testing: clients can set this flag to force
// creation of IPv6 sockets to return EAFNOSUPPORT.
export let mutable socket_disable_i_pv6: boolean

// Sockaddr represents a socket address.
export interface Sockaddr {
    private function sockaddr() -> (unsafe::Pointer, Socklen, Error)
}

// SockaddrInet4 implements the Sockaddr interface for AF_INET type sockets.
export struct SockaddrInet4 {
    export port: integer `json:"Port" xml:"Port,xdefault"`,
    export addr: [byte; 4] `json:"Addr" xml:"Addr,xdefault"`,
    raw: RawSockaddrInet4,
}

// SockaddrInet6 implements the Sockaddr interface for AF_INET6 type sockets.
export struct SockaddrInet6 {
    export port: integer `json:"Port" xml:"Port,xdefault"`,
    export zone_id: uint32 `json:"ZoneId" xml:"ZoneId,xdefault"`,
    export addr: [byte; 16] `json:"Addr" xml:"Addr,xdefault"`,
    raw: RawSockaddrInet6,
}

// SockaddrUnix implements the Sockaddr interface for AF_UNIX type sockets.
export struct SockaddrUnix {
    export name: string `json:"Name" xml:"Name,xdefault"`,
    raw: RawSockaddrUnix,
}

export function bind(fd: integer, sa: Sockaddr) -> Error {
    let mutable err: Error = nil
    _ = err
    let (ptr, n, _tmp) = sa.sockaddr()
    err = _tmp
    if err != nil {
        return err
    }
    return bind_1(fd, ptr, n)
}

export function connect(fd: integer, sa: Sockaddr) -> Error {
    let mutable err: Error = nil
    _ = err
    let (ptr, n, _tmp) = sa.sockaddr()
    err = _tmp
    if err != nil {
        return err
    }
    return connect_1(fd, ptr, n)
}

export function getpeername(fd: integer) -> (Sockaddr, Error) {
    let mutable err: Error = nil
    _ = err
    let rsa: RawSockaddrAny = RawSockaddrAny {}
    let len_1: Socklen = SIZEOF_SOCKADDR_ANY
    {
        err = getpeername_1(fd, &rsa, &len_1)
        if err != nil {
            return (nil, err)
        }
    }
    return any_to_sockaddr(fd, &rsa)
}

export function getsockopt_byte(fd: integer, level: integer, opt: integer) -> (byte, Error) {
    let mutable err: Error = nil
    _ = err
    let n: byte = 0
    let vallen = (1 as Socklen)
    err = getsockopt(fd, level, opt, ((&n) as unsafe::Pointer), &vallen)
    return (n, err)
}

export function getsockopt_int(fd: integer, level: integer, opt: integer) -> (integer, Error) {
    let mutable err: Error = nil
    _ = err
    let n: int32 = 0
    let vallen = (4 as Socklen)
    err = getsockopt(fd, level, opt, ((&n) as unsafe::Pointer), &vallen)
    return ((n as integer), err)
}

export function getsockopt_inet4_addr(fd: integer, level: integer, opt: integer) -> ([byte; 4], Error) {
    let mutable value: [byte; 4] = ([byte; 4])::zero()
    _ = value
    let mutable err: Error = nil
    _ = err
    let vallen = (4 as Socklen)
    err = getsockopt(fd, level, opt, ((&value[0]) as unsafe::Pointer), &vallen)
    return (value, err)
}

export function getsockopt_ip_mreq(fd: integer, level: integer, opt: integer) -> (&IPMreq, Error) {
    let value: IPMreq = IPMreq {}
    let vallen = (SIZEOF_IP_MREQ as Socklen)
    let err = getsockopt(fd, level, opt, ((&value) as unsafe::Pointer), &vallen)
    return (&value, err)
}

export function getsockopt_i_pv6_mreq(fd: integer, level: integer, opt: integer) -> (&IPv6Mreq, Error) {
    let value: IPv6Mreq = IPv6Mreq {}
    let vallen = (SIZEOF_I_PV6_MREQ as Socklen)
    let err = getsockopt(fd, level, opt, ((&value) as unsafe::Pointer), &vallen)
    return (&value, err)
}

export function getsockopt_i_pv6_mtu_info(fd: integer, level: integer, opt: integer) -> (&IPv6MTUInfo, Error) {
    let value: IPv6MTUInfo = IPv6MTUInfo {}
    let vallen = (SIZEOF_I_PV6_MTU_INFO as Socklen)
    let err = getsockopt(fd, level, opt, ((&value) as unsafe::Pointer), &vallen)
    return (&value, err)
}

export function getsockopt_icm_pv6_filter(fd: integer, level: integer, opt: integer) -> (&ICMPv6Filter, Error) {
    let value: ICMPv6Filter = ICMPv6Filter {}
    let vallen = (SIZEOF_ICM_PV6_FILTER as Socklen)
    let err = getsockopt(fd, level, opt, ((&value) as unsafe::Pointer), &vallen)
    return (&value, err)
}

export function getsockopt_linger(fd: integer, level: integer, opt: integer) -> (&Linger, Error) {
    let linger: Linger = Linger {}
    let vallen = (SIZEOF_LINGER as Socklen)
    let err = getsockopt(fd, level, opt, ((&linger) as unsafe::Pointer), &vallen)
    return (&linger, err)
}

export function getsockopt_timeval(fd: integer, level: integer, opt: integer) -> (&Timeval, Error) {
    let tv: Timeval = Timeval {}
    let vallen = (unsafe::sizeof(tv) as Socklen)
    let err = getsockopt(fd, level, opt, ((&tv) as unsafe::Pointer), &vallen)
    return (&tv, err)
}

export function getsockopt_uint64(fd: integer, level: integer, opt: integer) -> (uint64, Error) {
    let mutable err: Error = nil
    _ = err
    let n: uint64 = 0
    let vallen = (8 as Socklen)
    err = getsockopt(fd, level, opt, ((&n) as unsafe::Pointer), &vallen)
    return (n, err)
}

export function recvfrom(fd: integer, p: [byte], flags: integer) -> (integer, Sockaddr, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable from: Sockaddr = nil
    _ = from
    let mutable err: Error = nil
    _ = err
    let rsa: RawSockaddrAny = RawSockaddrAny {}
    let len_1: Socklen = SIZEOF_SOCKADDR_ANY
    {
        (n, err) = recvfrom_1(fd, p, flags, &rsa, &len_1)
        if err != nil {
            return (n, from, err)
        }
    }
    if rsa.addr.family != AF_UNSPEC {
        (from, err) = any_to_sockaddr(fd, &rsa)
    }
    return (n, from, err)
}

export function sendto(fd: integer, p: [byte], flags: integer, to: Sockaddr) -> Error {
    let mutable err: Error = nil
    _ = err
    let (ptr, n, _tmp) = to.sockaddr()
    err = _tmp
    if err != nil {
        return err
    }
    return sendto_1(fd, p, flags, ptr, n)
}

export function setsockopt_byte(fd: integer, level: integer, opt: integer, value: byte) -> Error {
    return setsockopt(fd, level, opt, ((&value) as unsafe::Pointer), 1)
}

export function setsockopt_int(fd: integer, level: integer, opt: integer, value: integer) -> Error {
    let n = (value as int32)
    return setsockopt(fd, level, opt, ((&n) as unsafe::Pointer), 4)
}

export function setsockopt_inet4_addr(fd: integer, level: integer, opt: integer, value: [byte; 4]) -> Error {
    return setsockopt(fd, level, opt, ((&value[0]) as unsafe::Pointer), 4)
}

export function setsockopt_ip_mreq(fd: integer, level: integer, opt: integer, mreq: &IPMreq) -> Error {
    return setsockopt(fd, level, opt, (mreq as unsafe::Pointer), SIZEOF_IP_MREQ)
}

export function setsockopt_i_pv6_mreq(fd: integer, level: integer, opt: integer, mreq: &IPv6Mreq) -> Error {
    return setsockopt(fd, level, opt, (mreq as unsafe::Pointer), SIZEOF_I_PV6_MREQ)
}

export function setsockopt_icm_pv6_filter(fd: integer, level: integer, opt: integer, filter: &ICMPv6Filter) -> Error {
    return setsockopt(fd, level, opt, (filter as unsafe::Pointer), SIZEOF_ICM_PV6_FILTER)
}

export function setsockopt_linger(fd: integer, level: integer, opt: integer, l: &Linger) -> Error {
    return setsockopt(fd, level, opt, (l as unsafe::Pointer), SIZEOF_LINGER)
}

export function setsockopt_string(fd: integer, level: integer, opt: integer, s: string) -> Error {
    let mutable p: unsafe::Pointer = nil
    if s.length() > 0 {
        p = ((&(s as [byte])[0]) as unsafe::Pointer)
    }
    return setsockopt(fd, level, opt, p, (s.length() as uintptr))
}

export function setsockopt_timeval(fd: integer, level: integer, opt: integer, tv: &Timeval) -> Error {
    return setsockopt(fd, level, opt, (tv as unsafe::Pointer), unsafe::sizeof(*tv))
}

export function setsockopt_uint64(fd: integer, level: integer, opt: integer, value: uint64) -> Error {
    return setsockopt(fd, level, opt, ((&value) as unsafe::Pointer), 8)
}

export function socket(domain: integer, typ: integer, proto: integer) -> (integer, Error) {
    let mutable fd: integer = 0
    _ = fd
    let mutable err: Error = nil
    _ = err
    if (domain == AF_INET6) and socket_disable_i_pv6 {
        return (-1, EAFNOSUPPORT)
    }
    (fd, err) = socket_1(domain, typ, proto)
    return (fd, err)
}

export function socketpair(domain: integer, typ: integer, proto: integer) -> ([integer; 2], Error) {
    let mutable fd: [integer; 2] = ([integer; 2])::zero()
    _ = fd
    let mutable err: Error = nil
    _ = err
    let fdx: [int32; 2] = ([int32; 2])::zero()
    err = socketpair_1(domain, typ, proto, &fdx)
    if err == nil {
        fd[0] = (fdx[0] as integer)
        fd[1] = (fdx[1] as integer)
    }
    return (fd, err)
}

let mutable io_sync: int64

export function close_on_exec(fd: integer) {
    fcntl_1(fd, F_SETFD, FD_CLOEXEC)
}

export function set_nonblock(fd: integer, nonblocking: boolean) -> Error {
    let mutable err: Error = nil
    _ = err
    let (mutable flag, _tmp) = fcntl_1(fd, F_GETFL, 0)
    err = _tmp
    if err != nil {
        return err
    }
    if nonblocking {
        flag |= O_NONBLOCK
    } else {
        flag &= ~O_NONBLOCK
    }
    (_, err) = fcntl_1(fd, F_SETFL, flag)
    return err
}

// Exec calls execve(2), which replaces the calling executable in the process
// tree. argv0 should be the full path to an executable ("/bin/ls") and the
// executable name should also be the first argument in argv (["ls", "-l"]).
// envv are the environment variables that should be passed to the new
// process (["USER=go", "PWD=/tmp"]).
export function exec(argv0: string, argv: [string], envv: [string]) -> Error {
    return syscall_pkg::exec(argv0, argv, envv)
}

export function getag(path: string) -> (uint16, uint16, Error) {
    let mutable ccsid: uint16 = 0
    _ = ccsid
    let mutable flag: uint16 = 0
    _ = flag
    let mutable err: Error = nil
    _ = err
    let val: [byte; 8] = ([byte; 8])::zero()
    let (mutable sz, _tmp) = getxattr_2(path, "ccsid", val[..])
    err = _tmp
    if err != nil {
        return (ccsid, flag, err)
    }
    ccsid = (encode_data(val[0..<sz]) as uint16)
    (sz, err) = getxattr_2(path, "flags", val[..])
    if err != nil {
        return (ccsid, flag, err)
    }
    flag = ((encode_data(val[0..<sz]) >> 15) as uint16)
    return (ccsid, flag, err)
}

// Mount begin
function impl_mount(source: string, target: string, fstype: string, flags: uintptr, data: string) -> Error {
    let mutable err: Error = nil
    _ = err
    let mutable p0: &byte = nil
    (p0, err) = byte_ptr_from_string(source)
    if err != nil {
        return err
    }
    let mutable p1: &byte = nil
    (p1, err) = byte_ptr_from_string(target)
    if err != nil {
        return err
    }
    let mutable p2: &byte = nil
    (p2, err) = byte_ptr_from_string(fstype)
    if err != nil {
        return err
    }
    let mutable p3: &byte = nil
    (p3, err) = byte_ptr_from_string(data)
    if err != nil {
        return err
    }
    runtime::enter_syscall()
    let (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_MOUNT1_A << 4), ((p0 as unsafe::Pointer) as uintptr), ((p1 as unsafe::Pointer) as uintptr), ((p2 as unsafe::Pointer) as uintptr), (flags as uintptr), ((p3 as unsafe::Pointer) as uintptr))
    runtime::exit_syscall()
    if (r0 as int64) == -1 {
        err = errno_err2(e1, e2)
    }
    return err
}

//x:nosplit
extern function get_mount_addr() -> &((source: string, target: string, fstype: string, flags: uintptr, data: string) -> Error)

export let mount_2 = enter_mount

function enter_mount(source: string, target: string, fstype: string, flags: uintptr, data: string) -> Error {
    let funcref = get_mount_addr()
    if valid_mount() {
        *funcref = impl_mount
    } else {
        *funcref = legacy_mount
    }
    return (*funcref)(source, target, fstype, flags, data)
}

function legacy_mount(source: string, target: string, mutable fstype: string, flags: uintptr, data: string) -> Error {
    {
        let needspace = 8 - fstype.length()
        if needspace <= 0 {
            fstype = fstype[0..<8]
        } else {
            fstype += "        "[0..<needspace]
        }
    }
    return mount_le(target, source, fstype, (flags as uint32), (data.length() as int32), data)
}

function valid_mount() -> boolean {
    if funcptrtest(get_zos_lib_vec() + (SYS_MOUNT1_A << 4), "") == 0 {
        {
            let (name, err) = get_le_func_name(get_zos_lib_vec() + (SYS_MOUNT1_A << 4))
            if err == nil {
                return name == "__mount1_a"
            }
        }
    }
    return false
}

// Unmount begin
function impl_unmount(target: string, flags: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    let mutable p0: &byte = nil
    (p0, err) = byte_ptr_from_string(target)
    if err != nil {
        return err
    }
    runtime::enter_syscall()
    let (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_UMOUNT2_A << 4), ((p0 as unsafe::Pointer) as uintptr), (flags as uintptr))
    runtime::exit_syscall()
    if (r0 as int64) == -1 {
        err = errno_err2(e1, e2)
    }
    return err
}

//x:nosplit
extern function get_unmount_addr() -> &((target: string, flags: integer) -> Error)

export let unmount_1 = enter_unmount

function enter_unmount(target: string, flags: integer) -> Error {
    let funcref = get_unmount_addr()
    if funcptrtest(get_zos_lib_vec() + (SYS_UMOUNT2_A << 4), "") == 0 {
        *funcref = impl_unmount
    } else {
        *funcref = legacy_unmount
    }
    return (*funcref)(target, flags)
}

function legacy_unmount(name: string, mtm: integer) -> Error {
    let mutable err: Error = nil
    _ = err
    if name[0] != '/' {
        return unmount_le(name, mtm)
    }
    let b2s = function(arr: [byte]) -> string {
        let mutable str: string = ""
        {
            let mutable i = 0
            while i < arr.length() {
                if arr[i] == 0 {
                    str = (arr[..<i] as string)
                    break
                }
                i += 1
            }
        }
        return str
    }
    let buffer: struct { header: W_Mnth, fsinfo: [W_Mntent; 64] } = struct { header: W_Mnth, fsinfo: [W_Mntent; 64] } {}
    let (fs_count, _tmp) = w_getmntent_a((((&buffer) as unsafe::Pointer) as (&byte)), (unsafe::sizeof(buffer) as integer))
    err = _tmp
    if err == nil {
        err = EINVAL
        {
            let mutable i_1 = 0
            while i_1 < fs_count {
                if b2s(buffer.fsinfo[i_1].mountpoint[..]) == name {
                    err = unmount_le(b2s(buffer.fsinfo[i_1].fsname[..]), mtm)
                    break
                }
                i_1 += 1
            }
        }
    } else if fs_count == 0 {
        err = EINVAL
    }
    return err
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

function dirent_le_to_dirent_unix(dirent: &DirentLE, dir: uintptr, mutable path: string) -> (Dirent, Error) {
    let mutable d: Dirent = Dirent {}
    d.ino = (dirent.ino as uint64)
    let (offset, mutable err) = telldir(dir)
    if err != nil {
        return (d, err)
    }
    d.off = (offset as int64)
    let s = (bytes::split(dirent.name[..], ([byte]) { 0 })[0] as string)
    d.name[..].copy_from(s)
    d.reclen = ((24 + d.name_string().length()) as uint16)
    let st: Stat_t = Stat_t {}
    path = path + "/" + s
    err = lstat(path, &st)
    if err != nil {
        return (d, err)
    }
    d.type = ((st.mode >> 24) as uint8)
    return (d, err)
}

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
        let (path, _tmp_1) = zos_fd_to_path(fd)
        err = _tmp_1
        if err != nil {
            (n, err) = (0, err)
            return
        }
        let (d, _tmp_2) = opendir(path)
        err = _tmp_2
        if err != nil {
            (n, err) = (0, err)
            return
        }
        defer closedir(d)
        let mutable cnt: int64 = 0
        loop {
            let entry_le: DirentLE = DirentLE {}
            let entryp_le: &DirentLE = nil
            let mutable e = readdir_r(d, &entry_le, &entryp_le)
            if e != nil {
                (n, err) = (n, e)
                return
            }
            if entryp_le == nil {
                break
            }
            if skip > 0 {
                skip -= 1
                cnt += 1
                continue
            }
            let (entry, _tmp_3) = dirent_le_to_dirent_unix(&entry_le, d, path)
            e = _tmp_3
            if e != nil {
                (n, err) = (n, e)
                return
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

export function err2ad() -> &integer {
    let mutable eadd: &integer = nil
    _ = eadd
    let (r0, _, _) = call_le_func_with_err(get_zos_lib_vec() + (SYS_ERR2_AD << 4))
    eadd = ((r0 as unsafe::Pointer) as (&integer))
    return eadd
}

export function zos_console_printf(format: string, v: [any]...) -> (integer, Error) {
    struct Cmsg {
        _: uint16,
        __1: [uint8; 2],
        msg_length: uint32,
        msg: uintptr,
        __2: [uint8; 4],
    }
    let msg = fmt::sprintf(format, v...)
    let strptr = ((((&msg) as unsafe::Pointer) as (&reflect::StringHeader)).data as unsafe::Pointer)
    let len_1 = (((&msg) as unsafe::Pointer) as (&reflect::StringHeader)).len
    let cmsg = Cmsg { msg_length: (len_1 as uint32), msg: (strptr as uintptr) }
    let cmd = (0 as uint32)
    runtime::enter_syscall()
    let (rc, err2, err1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_CONSOLE_A << 4), (((&cmsg) as unsafe::Pointer) as uintptr), 0, (((&cmd) as unsafe::Pointer) as uintptr))
    runtime::exit_syscall()
    if rc != 0 {
        return (0, fmt::errorf("%s (errno2=0x%x)\n", err1.error(), err2))
    }
    return (0, nil)
}

export function zos_string_to_ebcdic_bytes(str: string, nullterm: boolean) -> [byte] {
    let mutable ebcdic_bytes: [byte] = nil
    _ = ebcdic_bytes
    if nullterm {
        ebcdic_bytes = ((str + "\x00") as [byte])
    } else {
        ebcdic_bytes = (str as [byte])
    }
    a2e(ebcdic_bytes)
    return ebcdic_bytes
}

export function zos_ebcdic_bytes_to_string(b: [byte], trim_right: boolean) -> string {
    let mutable str: string = ""
    _ = str
    let res = ([byte])::with_length(b.length())
    res.copy_from(b)
    e2a(res)
    if trim_right {
        str = (bytes::trim_right(res, " \x00") as string)
    } else {
        str = (res as string)
    }
    return str
}

function fd_to_path(dirfd_1: integer) -> (string, Error) {
    let buffer: [byte; 1024] = ([byte; 1024])::zero()
    let mutable ret = runtime::call_le_func_by_ptr(runtime::xplink_libvec + (SYS_W_IOCTL << 4), ([uintptr]) { (dirfd_1 as uintptr), 17, 1024, (((&buffer[0]) as unsafe::Pointer) as uintptr) })
    if ret == 0 {
        let mutable zb = bytes::index_byte(buffer[..], 0)
        if zb == -1 {
            zb = buffer.length()
        }
        runtime::call_le_func_by_ptr(runtime::xplink_libvec + (SYS_E2_A_L << 4), ([uintptr]) { (((&buffer[0]) as unsafe::Pointer) as uintptr), (zb as uintptr) })
        return ((buffer[..<zb] as string), nil)
    }
    let errno = ((*((runtime::call_le_func_by_ptr(runtime::xplink_libvec + (SYS_ERRNO << 4), ([uintptr])::with_length(0)) as unsafe::Pointer) as (&int32))) as integer)
    let errno2_1 = (runtime::call_le_func_by_ptr(runtime::xplink_libvec + (SYS_ERRNO2 << 4), ([uintptr])::with_length(0)) as integer)
    ret = runtime::call_le_func_by_ptr(runtime::xplink_libvec + (SYS_STRERROR_R << 4), ([uintptr]) { (errno as uintptr), (((&buffer[0]) as unsafe::Pointer) as uintptr), 1024 })
    if ret == 0 {
        let mutable zb_1 = bytes::index_byte(buffer[..], 0)
        if zb_1 == -1 {
            zb_1 = buffer.length()
        }
        return ("", fmt::errorf("%s (errno2=0x%x)", buffer[..<zb_1], errno2_1))
    } else {
        return ("", fmt::errorf("fdToPath errno %d (errno2=0x%x)", errno, errno2_1))
    }
}

function impl_mkfifoat(dirfd_1: integer, path: string, mode: uint32) -> Error {
    let mutable err: Error = nil
    _ = err
    let mutable p0: &byte = nil
    (p0, err) = byte_ptr_from_string(path)
    if err != nil {
        return err
    }
    runtime::enter_syscall()
    let (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_MKFIFOAT_A << 4), (dirfd_1 as uintptr), ((p0 as unsafe::Pointer) as uintptr), (mode as uintptr))
    runtime::exit_syscall()
    if (r0 as int64) == -1 {
        err = errno_err2(e1, e2)
    }
    return err
}

//x:nosplit
extern function get_mkfifoat_addr() -> &((dirfd: integer, path: string, mode: uint32) -> Error)

export let mkfifoat_1 = enter_mkfifoat

function enter_mkfifoat(dirfd_1: integer, path: string, mode: uint32) -> Error {
    let funcref = get_mkfifoat_addr()
    if funcptrtest(get_zos_lib_vec() + (SYS_MKFIFOAT_A << 4), "") == 0 {
        *funcref = impl_mkfifoat
    } else {
        *funcref = legacy_mkfifoat
    }
    return (*funcref)(dirfd_1, path, mode)
}

function legacy_mkfifoat(dirfd_1: integer, path: string, mode: uint32) -> Error {
    let mutable err: Error = nil
    _ = err
    let (dirname, _tmp) = zos_fd_to_path(dirfd_1)
    err = _tmp
    if err != nil {
        return err
    }
    return mkfifo(dirname + "/" + path, mode)
}

function fcntl_as_is(fd: uintptr, cmd: integer, arg: uintptr) -> (integer, Error) {
    let mutable val: integer = 0
    _ = val
    let mutable err: Error = nil
    _ = err
    runtime::enter_syscall()
    let (r0, e2, e1) = call_le_func_with_err(get_zos_lib_vec() + (SYS_FCNTL << 4), (fd as uintptr), (cmd as uintptr), arg)
    runtime::exit_syscall()
    val = (r0 as integer)
    if (r0 as int64) == -1 {
        err = errno_err2(e1, e2)
    }
    return (val, err)
}

export function fcntl(fd: uintptr, cmd: integer, op: any) -> (integer, Error) {
    let mutable ret: integer = 0
    _ = ret
    let mutable err: Error = nil
    _ = err
    when op is {
        &Flock_t => {
            err = fcntl_flock(fd, cmd, assert_as<&Flock_t>(op))
            if err != nil {
                ret = -1
            }
            return (ret, err)
        }
        integer => {
            return fcntl_int(fd, cmd, assert_as<integer>(op))
        }
        &F_cnvrt => {
            return fcntl_as_is(fd, cmd, ((assert_as<&F_cnvrt>(op) as unsafe::Pointer) as uintptr))
        }
        unsafe::Pointer => {
            return fcntl_as_is(fd, cmd, (assert_as<unsafe::Pointer>(op) as uintptr))
        }
        _ => {
            return (-1, EINVAL)
        }
    }
    return (ret, err)
}

export function sendfile(outfd: integer, infd: integer, offset: &int64, count: integer) -> (integer, Error) {
    if RACEENABLED {
        race_release_merge(((&io_sync) as unsafe::Pointer))
    }
    return sendfile_1(outfd, infd, offset, count)
}

function sendfile_1(outfd: integer, infd: integer, offset: &int64, count: integer) -> (integer, Error) {
    let mutable err: Error = nil
    _ = err
    let (original_offset, _tmp) = seek(infd, 0, SEEK_CUR)
    err = _tmp
    if err != nil {
        return (-1, err)
    }
    if offset != nil {
        let (_, mutable err_1) = seek(infd, *offset, SEEK_SET)
        if err_1 != nil {
            return (-1, err_1)
        }
    }
    let mutable buf = ([byte])::with_length(count)
    let mutable read_buf = ([byte])::with_length(0)
    let n: integer = 0
    {
        let mutable i = 0
        while i < count {
            let (n_1, mutable err_2) = read(infd, buf)
            if n_1 == 0 {
                if err_2 != nil {
                    return (-1, err_2)
                } else {
                    break
                }
            }
            read_buf = read_buf.extend(buf)
            buf = buf[0..<0]
            i += n
        }
    }
    let (n2, _tmp_1) = write(outfd, read_buf)
    err = _tmp_1
    if err != nil {
        return (-1, err)
    }
    if offset != nil {
        *offset = *offset + (n as int64)
        let (_, mutable err_3) = seek(infd, original_offset, SEEK_SET)
        if err_3 != nil {
            return (-1, err_3)
        }
    }
    return (n2, nil)
}
