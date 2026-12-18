// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build dragonfly || freebsd || linux || netbsd

module unix

import unsafe

// fcntl64Syscall is usually SYS_FCNTL, but is overridden on 32-bit Linux
// systems by fcntl_linux_32bit.go to be SYS_FCNTL64.
let mutable fcntl64_syscall: uintptr = SYS_FCNTL

function fcntl_1(fd: integer, cmd: integer, arg: integer) -> (integer, Error) {
    let (valptr, _, errno) = syscall(fcntl64_syscall, (fd as uintptr), (cmd as uintptr), (arg as uintptr))
    let mutable err: Error = nil
    if errno != 0 {
        err = errno
    }
    return ((valptr as integer), err)
}

// FcntlInt performs a fcntl syscall on fd with the provided command and argument.
export function fcntl_int(fd: uintptr, cmd: integer, arg: integer) -> (integer, Error) {
    return fcntl_1((fd as integer), cmd, arg)
}

// FcntlFlock performs a fcntl syscall for the F_GETLK, F_SETLK or F_SETLKW command.
export function fcntl_flock(fd: uintptr, cmd: integer, lk: &Flock_t) -> Error {
    let (_, _, errno) = syscall(fcntl64_syscall, fd, (cmd as uintptr), ((lk as unsafe::Pointer) as uintptr))
    if errno == 0 {
        return nil
    }
    return errno
}
