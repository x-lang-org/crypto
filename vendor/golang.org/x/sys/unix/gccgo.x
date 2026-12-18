// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build gccgo && !aix && !hurd

module unix

import syscall as syscall_pkg

extern function real_syscall_no_error(trap: uintptr, a1: uintptr, a2: uintptr, a3: uintptr, a4: uintptr, a5: uintptr, a6: uintptr, a7: uintptr, a8: uintptr, a9: uintptr) -> uintptr

extern function real_syscall(trap: uintptr, a1: uintptr, a2: uintptr, a3: uintptr, a4: uintptr, a5: uintptr, a6: uintptr, a7: uintptr, a8: uintptr, a9: uintptr) -> (uintptr, uintptr)

export function syscall_no_error(trap: uintptr, a1: uintptr, a2: uintptr, a3: uintptr) -> (uintptr, uintptr) {
    syscall_pkg::entersyscall()
    let r = real_syscall_no_error(trap, a1, a2, a3, 0, 0, 0, 0, 0, 0)
    syscall_pkg::exitsyscall()
    return (r, 0)
}

export function syscall(trap: uintptr, a1: uintptr, a2: uintptr, a3: uintptr) -> (uintptr, uintptr, syscall_pkg::Errno) {
    syscall_pkg::entersyscall()
    let (r, errno) = real_syscall(trap, a1, a2, a3, 0, 0, 0, 0, 0, 0)
    syscall_pkg::exitsyscall()
    return (r, 0, (errno as syscall_pkg::Errno))
}

export function syscall6(trap: uintptr, a1: uintptr, a2: uintptr, a3: uintptr, a4: uintptr, a5: uintptr, a6: uintptr) -> (uintptr, uintptr, syscall_pkg::Errno) {
    syscall_pkg::entersyscall()
    let (r, errno) = real_syscall(trap, a1, a2, a3, a4, a5, a6, 0, 0, 0)
    syscall_pkg::exitsyscall()
    return (r, 0, (errno as syscall_pkg::Errno))
}

export function syscall9(trap: uintptr, a1: uintptr, a2: uintptr, a3: uintptr, a4: uintptr, a5: uintptr, a6: uintptr, a7: uintptr, a8: uintptr, a9: uintptr) -> (uintptr, uintptr, syscall_pkg::Errno) {
    syscall_pkg::entersyscall()
    let (r, errno) = real_syscall(trap, a1, a2, a3, a4, a5, a6, a7, a8, a9)
    syscall_pkg::exitsyscall()
    return (r, 0, (errno as syscall_pkg::Errno))
}

export function raw_syscall_no_error(trap: uintptr, a1: uintptr, a2: uintptr, a3: uintptr) -> (uintptr, uintptr) {
    let r = real_syscall_no_error(trap, a1, a2, a3, 0, 0, 0, 0, 0, 0)
    return (r, 0)
}

export function raw_syscall(trap: uintptr, a1: uintptr, a2: uintptr, a3: uintptr) -> (uintptr, uintptr, syscall_pkg::Errno) {
    let (r, errno) = real_syscall(trap, a1, a2, a3, 0, 0, 0, 0, 0, 0)
    return (r, 0, (errno as syscall_pkg::Errno))
}

export function raw_syscall6(trap: uintptr, a1: uintptr, a2: uintptr, a3: uintptr, a4: uintptr, a5: uintptr, a6: uintptr) -> (uintptr, uintptr, syscall_pkg::Errno) {
    let (r, errno) = real_syscall(trap, a1, a2, a3, a4, a5, a6, 0, 0, 0)
    return (r, 0, (errno as syscall_pkg::Errno))
}
