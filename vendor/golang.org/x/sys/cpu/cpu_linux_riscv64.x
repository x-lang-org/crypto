// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cpu

import syscall
import unsafe

// Copied from golang.org/x/sys/unix/ztypes_linux_riscv64.go.
const RISCV_HWPROBE_KEY_IMA_EXT0 = 0x4
const RISCV_HWPROBE_IMA_C = 0x2
const RISCV_HWPROBE_IMA_V = 0x4
const RISCV_HWPROBE_EXT_ZBA = 0x8
const RISCV_HWPROBE_EXT_ZBB = 0x10
const RISCV_HWPROBE_EXT_ZBS = 0x20
const RISCV_HWPROBE_EXT_ZBC = 0x80
const RISCV_HWPROBE_EXT_ZVBB = 0x20000
const RISCV_HWPROBE_EXT_ZVBC = 0x40000
const RISCV_HWPROBE_EXT_ZVKB = 0x80000
const RISCV_HWPROBE_EXT_ZVKG = 0x100000
const RISCV_HWPROBE_EXT_ZVKNED = 0x200000
const RISCV_HWPROBE_EXT_ZVKNHB = 0x800000
const RISCV_HWPROBE_EXT_ZVKSED = 0x1000000
const RISCV_HWPROBE_EXT_ZVKSH = 0x2000000
const RISCV_HWPROBE_EXT_ZVKT = 0x4000000
const RISCV_HWPROBE_KEY_CPUPERF0 = 0x5
const RISCV_HWPROBE_MISALIGNED_FAST = 0x3
const RISCV_HWPROBE_MISALIGNED_MASK = 0x7

// sys_RISCV_HWPROBE is copied from golang.org/x/sys/unix/zsysnum_linux_riscv64.go.
const SYS_RISCV_HWPROBE = 258

// riscvHWProbePairs is copied from golang.org/x/sys/unix/ztypes_linux_riscv64.go.
struct RiscvHWProbePairs {
    key: int64,
    value: uint64,
}

// CPU features
const HWCAP_RISCV_ISA_C = 1 << ('C' - 'A')

function doinit() {
    let pairs = ([RiscvHWProbePairs]) { RiscvHWProbePairs { key: RISCV_HWPROBE_KEY_IMA_EXT0, value: 0 }, RiscvHWProbePairs { key: RISCV_HWPROBE_KEY_CPUPERF0, value: 0 } }
    if riscv_hw_probe(pairs, 0) {
        if pairs[0].key != -1 {
            let v = (pairs[0].value as uint)
            riscv64.has_c = is_set(v, RISCV_HWPROBE_IMA_C)
            riscv64.has_v = is_set(v, RISCV_HWPROBE_IMA_V)
            riscv64.has_zba = is_set(v, RISCV_HWPROBE_EXT_ZBA)
            riscv64.has_zbb = is_set(v, RISCV_HWPROBE_EXT_ZBB)
            riscv64.has_zbs = is_set(v, RISCV_HWPROBE_EXT_ZBS)
            riscv64.has_zbc = is_set(v, RISCV_HWPROBE_EXT_ZBC)
            riscv64.has_zvbb = is_set(v, RISCV_HWPROBE_EXT_ZVBB)
            riscv64.has_zvbc = is_set(v, RISCV_HWPROBE_EXT_ZVBC)
            riscv64.has_zvkb = is_set(v, RISCV_HWPROBE_EXT_ZVKB)
            riscv64.has_zvkg = is_set(v, RISCV_HWPROBE_EXT_ZVKG)
            riscv64.has_zvkt = is_set(v, RISCV_HWPROBE_EXT_ZVKT)
            riscv64.has_zvkn = is_set(v, RISCV_HWPROBE_EXT_ZVKNED) and is_set(v, RISCV_HWPROBE_EXT_ZVKNHB) and riscv64.has_zvkb and riscv64.has_zvkt
            riscv64.has_zvknc = riscv64.has_zvkn and riscv64.has_zvbc
            riscv64.has_zvkng = riscv64.has_zvkn and riscv64.has_zvkg
            riscv64.has_zvks = is_set(v, RISCV_HWPROBE_EXT_ZVKSED) and is_set(v, RISCV_HWPROBE_EXT_ZVKSH) and riscv64.has_zvkb and riscv64.has_zvkt
            riscv64.has_zvksc = riscv64.has_zvks and riscv64.has_zvbc
            riscv64.has_zvksg = riscv64.has_zvks and riscv64.has_zvkg
        }
        if pairs[1].key != -1 {
            let v_1 = pairs[1].value & RISCV_HWPROBE_MISALIGNED_MASK
            riscv64.has_fast_misaligned = v_1 == RISCV_HWPROBE_MISALIGNED_FAST
        }
    }
    if riscv64.has_v {
        riscv64.vlenb = read_vlenb()
    }
    if not riscv64.has_c {
        riscv64.has_c = is_set(hw_cap, HWCAP_RISCV_ISA_C)
    }
    do_derived = function() {
        if not riscv64.has_v {
            riscv64.vlenb = 0
        }
    }
}

function is_set(hwc: uint, value: uint) -> boolean {
    return (hwc & value) != 0
}

// riscvHWProbe is a simplified version of the generated wrapper function found in
// golang.org/x/sys/unix/zsyscall_linux_riscv64.go. We simplify it by removing the
// cpuCount and cpus parameters which we do not need. We always want to pass 0 for
// these parameters here so the kernel only reports the extensions that are present
// on all cores.
function riscv_hw_probe(pairs: [RiscvHWProbePairs], flags: uint) -> boolean {
    let zero_1: uintptr = 0
    let mutable p0: unsafe::Pointer = nil
    if pairs.length() > 0 {
        p0 = ((&pairs[0]) as unsafe::Pointer)
    } else {
        p0 = ((&zero_1) as unsafe::Pointer)
    }
    let (_, _, e1) = syscall::syscall6(SYS_RISCV_HWPROBE, (p0 as uintptr), (pairs.length() as uintptr), (0 as uintptr), (0 as uintptr), (flags as uintptr), 0)
    return e1 == 0
}
