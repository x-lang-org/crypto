// Copyright 2020 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cpu

import syscall
import unsafe

const CTL_QUERY = -2
const SYSCTL_VERS1 = 0x1000000

let mutable zero: uintptr

function sysctl(mib: [int32], old: &byte, oldlen: &uintptr, new_1: &byte, newlen: uintptr) -> Error {
    let mutable p0: unsafe::Pointer = nil
    if mib.length() > 0 {
        p0 = ((&mib[0]) as unsafe::Pointer)
    } else {
        p0 = ((&zero) as unsafe::Pointer)
    }
    let (_, _, errno) = syscall::syscall6(syscall::SYS_SYSCTL, (p0 as uintptr), (mib.length() as uintptr), ((old as unsafe::Pointer) as uintptr), ((oldlen as unsafe::Pointer) as uintptr), ((new_1 as unsafe::Pointer) as uintptr), (newlen as uintptr))
    if errno != 0 {
        return errno
    }
    return nil
}

struct SysctlNode {
    export flags: uint32 `json:"Flags" xml:"Flags,xdefault"`,
    export num: int32 `json:"Num" xml:"Num,xdefault"`,
    export name: [int8; 32] `json:"Name" xml:"Name,xdefault"`,
    export ver: uint32 `json:"Ver" xml:"Ver,xdefault"`,
    rsvd: uint32,
    export un: [byte; 16] `json:"Un" xml:"Un,xdefault"`,
    sysctl_size: [byte; 8],
    sysctl_func: [byte; 8],
    sysctl_parent: [byte; 8],
    sysctl_desc: [byte; 8],
}

function sysctl_nodes(mutable mib: [int32]) -> ([SysctlNode], Error) {
    let olen: uintptr = 0
    mib = mib.appending(CTL_QUERY)
    let qnode = SysctlNode { flags: SYSCTL_VERS1 }
    let qp = (((&qnode) as unsafe::Pointer) as (&byte))
    let sz = unsafe::sizeof(qnode)
    {
        let err = sysctl(mib, nil, &olen, qp, sz)
        if err != nil {
            return (nil, err)
        }
    }
    let nodes = ([SysctlNode])::with_length(olen / sz)
    let np = (((&nodes[0]) as unsafe::Pointer) as (&byte))
    {
        let err_1 = sysctl(mib, np, &olen, qp, sz)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    return (nodes, nil)
}

function nametomib(name: string) -> ([int32], Error) {
    let mutable parts: [string] = nil
    let mutable last = 0
    {
        let mutable i = 0
        while i < name.length() {
            if name[i] == '.' {
                parts = parts.appending(name[last..<i])
                last = i + 1
            }
            i += 1
        }
    }
    parts = parts.appending(name[last..])
    let mutable mib = ([int32])::with_length(0)
    for (partno, part) in parts {
        let (nodes, err) = sysctl_nodes(mib)
        if err != nil {
            return (nil, err)
        }
        for node in nodes {
            let mutable n = ([byte])::with_length(0)
            for i_1 in 0..<node.name.length() {
                if node.name[i_1] != 0 {
                    n = n.appending((node.name[i_1] as byte))
                }
            }
            if (n as string) == part {
                mib = mib.appending((node.num as int32))
                break
            }
        }
        if mib.length() != (partno + 1) {
            return (nil, err)
        }
    }
    return (mib, nil)
}

// aarch64SysctlCPUID is struct aarch64_sysctl_cpu_id from NetBSD's <aarch64/armreg.h>
struct Aarch64SysctlCPUID {
    midr: uint64,
    revidr: uint64,
    mpidr: uint64,
    aa64dfr0: uint64,
    aa64dfr1: uint64,
    aa64isar0: uint64,
    aa64isar1: uint64,
    aa64mmfr0: uint64,
    aa64mmfr1: uint64,
    aa64mmfr2: uint64,
    aa64pfr0: uint64,
    aa64pfr1: uint64,
    aa64zfr0: uint64,
    mvfr0: uint32,
    mvfr1: uint32,
    mvfr2: uint32,
    pad: uint32,
    clidr: uint64,
    ctr: uint64,
}

function sysctl_cpuid(name: string) -> (&Aarch64SysctlCPUID, Error) {
    let (mib, err) = nametomib(name)
    if err != nil {
        return (nil, err)
    }
    let out = Aarch64SysctlCPUID {}
    let n = unsafe::sizeof(out)
    let (_, _, errno) = syscall::syscall6(syscall::SYS_SYSCTL, (((&mib[0]) as unsafe::Pointer) as uintptr), (mib.length() as uintptr), (((&out) as unsafe::Pointer) as uintptr), (((&n) as unsafe::Pointer) as uintptr), (0 as uintptr), (0 as uintptr))
    if errno != 0 {
        return (nil, errno)
    }
    return (&out, nil)
}

function doinit() {
    let (cpuid_1, err) = sysctl_cpuid("machdep.cpu0.cpu_id")
    if err != nil {
        set_minimal_features()
        return
    }
    parse_arm64_system_registers(cpuid_1.aa64isar0, cpuid_1.aa64isar1, cpuid_1.aa64pfr0)
    initialized = true
}
