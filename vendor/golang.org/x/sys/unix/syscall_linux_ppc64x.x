// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build linux && (ppc64 || ppc64le)

module unix

function set_timespec(sec: int64, nsec: int64) -> Timespec {
    return Timespec { sec: sec, nsec: nsec }
}

function set_timeval(sec: int64, usec: int64) -> Timeval {
    return Timeval { sec: sec, usec: usec }
}

export function (r: &PtraceRegs).pc() -> uint64 {
    return r.nip
}

export function (mutable r: &PtraceRegs).set_pc(pc: uint64) {
    r.nip = pc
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

export function sync_file_range(fd: integer, off: int64, n: int64, flags: integer) -> Error {
    return sync_file_range2(fd, flags, off, n)
}

export function kexec_file_load(kernel_fd: integer, initrd_fd: integer, cmdline: string, flags: integer) -> Error {
    let mutable cmdline_len = cmdline.length()
    if cmdline_len > 0 {
        cmdline_len += 1
    }
    return kexec_file_load_1(kernel_fd, initrd_fd, cmdline_len, cmdline, flags)
}
