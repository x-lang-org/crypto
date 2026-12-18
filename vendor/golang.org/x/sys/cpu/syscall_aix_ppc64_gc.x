// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Minimal copy of x/sys/unix so the cpu package can make a
// system call on AIX without depending on x/sys/unix.
// (See golang.org/issue/32102)

//x:build aix && ppc64 && gc

module cpu

import syscall
import unsafe

type SyscallFunc = uintptr

let mutable libc_getsystemcfg: SyscallFunc

alias Errno_1 = syscall::Errno

// Implemented in runtime/syscall_aix.go.
extern function raw_syscall6(trap: uintptr, nargs: uintptr, a1: uintptr, a2: uintptr, a3: uintptr, a4: uintptr, a5: uintptr, a6: uintptr) -> (uintptr, uintptr, Errno_1)

extern function syscall6(trap: uintptr, nargs: uintptr, a1: uintptr, a2: uintptr, a3: uintptr, a4: uintptr, a5: uintptr, a6: uintptr) -> (uintptr, uintptr, Errno_1)

function callgetsystemcfg(label_: integer) -> (uintptr, Errno_1) {
    let mutable r1: uintptr = 0
    _ = r1
    let mutable e1: Errno_1 = 0
    _ = e1
    (r1, _, e1) = syscall6((((&libc_getsystemcfg) as unsafe::Pointer) as uintptr), 1, (label_ as uintptr), 0, 0, 0, 0, 0)
    return (r1, e1)
}
