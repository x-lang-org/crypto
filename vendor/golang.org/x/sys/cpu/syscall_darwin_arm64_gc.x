// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Minimal copy from internal/cpu and runtime to make sysctl calls.

//x:build darwin && arm64 && gc

module cpu

import syscall
import unsafe

export alias Errno = syscall::Errno

// adapted from internal/cpu/cpu_arm64_darwin.go
function darwin_sysctl_enabled(name: [byte]) -> boolean {
    let out = (0 as int32)
    let nout = unsafe::sizeof(out)
    {
        let ret = sysctlbyname(&name[0], (((&out) as unsafe::Pointer) as (&byte)), &nout, nil, 0)
        if ret != nil {
            return false
        }
    }
    return out > 0
}

let mutable libc_sysctlbyname_trampoline_addr: uintptr

// adapted from runtime/sys_darwin.go in the pattern of sysctl() above, as defined in x/sys/unix
function sysctlbyname(name: &byte, old: &byte, oldlen: &uintptr, new_1: &byte, newlen: uintptr) -> Error {
    {
        let (_, _, err) = syscall_syscall6(libc_sysctlbyname_trampoline_addr, ((name as unsafe::Pointer) as uintptr), ((old as unsafe::Pointer) as uintptr), ((oldlen as unsafe::Pointer) as uintptr), ((new_1 as unsafe::Pointer) as uintptr), (newlen as uintptr), 0)
        if err != 0 {
            return err
        }
    }
    return nil
}

// Implemented in the runtime package (runtime/sys_darwin.go)
extern function syscall_syscall6(fn: uintptr, a1: uintptr, a2: uintptr, a3: uintptr, a4: uintptr, a5: uintptr, a6: uintptr) -> (uintptr, uintptr, Errno)
