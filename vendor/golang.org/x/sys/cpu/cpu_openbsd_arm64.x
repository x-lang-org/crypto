// Copyright 2022 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cpu

import syscall
import unsafe

// From OpenBSD's sys/sysctl.h.
const CTL_MACHDEP = 7
// From OpenBSD's machine/cpu.h.
const CPU_ID_AA64_ISAR0 = 2
const CPU_ID_AA64_ISAR1 = 3

// Implemented in the runtime package (runtime/sys_openbsd3.go)
extern function syscall_syscall6(fn: uintptr, a1: uintptr, a2: uintptr, a3: uintptr, a4: uintptr, a5: uintptr, a6: uintptr) -> (uintptr, uintptr, syscall::Errno)

function sysctl(mib: [uint32], old: &byte, oldlen: &uintptr, new_1: &byte, newlen: uintptr) -> Error {
    let (_, _, errno) = syscall_syscall6(libc_sysctl_trampoline_addr, (((&mib[0]) as unsafe::Pointer) as uintptr), (mib.length() as uintptr), ((old as unsafe::Pointer) as uintptr), ((oldlen as unsafe::Pointer) as uintptr), ((new_1 as unsafe::Pointer) as uintptr), (newlen as uintptr))
    if errno != 0 {
        return errno
    }
    return nil
}

let mutable libc_sysctl_trampoline_addr: uintptr

function sysctl_uint64(mib: [uint32]) -> (uint64, boolean) {
    let out: uint64 = 0
    let nout = unsafe::sizeof(out)
    {
        let err = sysctl(mib, (((&out) as unsafe::Pointer) as (&byte)), &nout, nil, 0)
        if err != nil {
            return (0, false)
        }
    }
    return (out, true)
}

function doinit() {
    set_minimal_features()
    let (isar0, mutable ok) = sysctl_uint64(([uint32]) { CTL_MACHDEP, CPU_ID_AA64_ISAR0 })
    if not ok {
        return
    }
    let (isar1, _tmp) = sysctl_uint64(([uint32]) { CTL_MACHDEP, CPU_ID_AA64_ISAR1 })
    ok = _tmp
    if not ok {
        return
    }
    parse_arm64_system_registers(isar0, isar1, 0)
    initialized = true
}
