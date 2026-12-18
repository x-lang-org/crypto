// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Minimal copy of x/sys/unix so the cpu package can make a
// system call on Darwin without depending on x/sys/unix.

//x:build darwin && amd64 && gc

module cpu

import syscall
import unsafe

type C_int = int32

// adapted from unix.Uname() at x/sys/unix/syscall_darwin.go L419
function darwin_os_release(release: &[byte; 256]) -> Error {
    const CTL_KERN = 0x1
    const KERN_OSRELEASE = 0x2
    let mib = ([C_int]) { CTL_KERN, KERN_OSRELEASE }
    let n = unsafe::sizeof(*release)
    return sysctl(mib, &release[0], &n, nil, 0)
}

export alias Errno = syscall::Errno

let mutable zero: uintptr

// from x/sys/unix/zsyscall_darwin_amd64.go L791-807
function sysctl(mib: [C_int], old: &byte, oldlen: &uintptr, new_1: &byte, newlen: uintptr) -> Error {
    let mutable p0: unsafe::Pointer = nil
    if mib.length() > 0 {
        p0 = ((&mib[0]) as unsafe::Pointer)
    } else {
        p0 = ((&zero) as unsafe::Pointer)
    }
    {
        let (_, _, err) = syscall_syscall6(libc_sysctl_trampoline_addr, (p0 as uintptr), (mib.length() as uintptr), ((old as unsafe::Pointer) as uintptr), ((oldlen as unsafe::Pointer) as uintptr), ((new_1 as unsafe::Pointer) as uintptr), (newlen as uintptr))
        if err != 0 {
            return err
        }
    }
    return nil
}

let mutable libc_sysctl_trampoline_addr: uintptr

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
