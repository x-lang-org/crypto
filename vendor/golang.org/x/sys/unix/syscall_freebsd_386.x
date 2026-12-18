// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build 386 && freebsd

module unix

import syscall as syscall_pkg
import unsafe

function set_timespec(sec: int64, nsec: int64) -> Timespec {
    return Timespec { sec: (sec as int32), nsec: (nsec as int32) }
}

function set_timeval(sec: int64, usec: int64) -> Timeval {
    return Timeval { sec: (sec as int32), usec: (usec as int32) }
}

export function set_kevent(mutable k: &Kevent_t, fd: integer, mode: integer, flags: integer) {
    k.ident = (fd as uint32)
    k.filter = (mode as int16)
    k.flags = (flags as uint16)
}

export function (mutable iov: &Iovec).set_len(length: integer) {
    iov.len = (length as uint32)
}

export function (mutable msghdr: &Msghdr).set_controllen(length: integer) {
    msghdr.controllen = (length as uint32)
}

export function (mutable msghdr: &Msghdr).set_iovlen(length: integer) {
    msghdr.iovlen = (length as int32)
}

export function (mutable cmsg: &Cmsghdr).set_len(length: integer) {
    cmsg.len = (length as uint32)
}

export function (mutable d: &PtraceIoDesc).set_len(length: integer) {
    d.len = (length as uint32)
}

function sendfile_1(outfd: integer, infd: integer, offset: &int64, count: integer) -> (integer, Error) {
    let mutable written: integer = 0
    _ = written
    let mutable err: Error = nil
    _ = err
    let written_out: uint64 = 0
    let (_, _, e1) = syscall9(SYS_SENDFILE, (infd as uintptr), (outfd as uintptr), ((*offset) as uintptr), (((*offset) >> 32) as uintptr), (count as uintptr), 0, (((&written_out) as unsafe::Pointer) as uintptr), 0, 0)
    if (e1 == 0) or (e1 == EINTR) or (e1 == EAGAIN) {
        written = (written_out as integer)
    }
    if e1 != 0 {
        err = e1
    }
    return (written, err)
}

export extern function syscall9(num: uintptr, a1: uintptr, a2: uintptr, a3: uintptr, a4: uintptr, a5: uintptr, a6: uintptr, a7: uintptr, a8: uintptr, a9: uintptr) -> (uintptr, uintptr, syscall_pkg::Errno)

export function ptrace_get_fs_base(pid: integer, fsbase: &int64) -> Error {
    return ptrace_ptr(PT_GETFSBASE, pid, (fsbase as unsafe::Pointer), 0)
}
