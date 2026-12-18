// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// CPU affinity functions

module unix

import math.bits
import unsafe

const CPU_SET_SIZE = CPU_SETSIZE / NCPUBITS

// CPUSet represents a bit mask of CPUs, to be used with [SchedGetaffinity], [SchedSetaffinity],
// and [SetMemPolicy].
//
// Note this type can only represent CPU IDs 0 through 1023.
// Use [CPUSetDynamic]/[NewCPUSet] instead to avoid this limit.
export type CPUSet = [CpuMask; CPU_SET_SIZE]

// CPUSetDynamic represents a bit mask of CPUs, to be used with [SchedGetaffinityDynamic],
// [SchedSetaffinityDynamic], and [SetMemPolicyDynamic]. Use [NewCPUSet] to allocate.
export type CPUSetDynamic = [CpuMask]

function sched_affinity(trap: uintptr, pid: integer, size: uintptr, ptr: unsafe::Pointer) -> Error {
    let (_, _, e) = raw_syscall(trap, (pid as uintptr), (size as uintptr), (ptr as uintptr))
    if e != 0 {
        return errno_err(e)
    }
    return nil
}

// SchedGetaffinity gets the CPU affinity mask of the thread specified by pid.
// If pid is 0 the calling thread is used.
export function sched_getaffinity(pid: integer, set: &CPUSet) -> Error {
    return sched_affinity(SYS_SCHED_GETAFFINITY, pid, unsafe::sizeof(*set), (set as unsafe::Pointer))
}

// SchedSetaffinity sets the CPU affinity mask of the thread specified by pid.
// If pid is 0 the calling thread is used.
export function sched_setaffinity(pid: integer, set: &CPUSet) -> Error {
    return sched_affinity(SYS_SCHED_SETAFFINITY, pid, unsafe::sizeof(*set), (set as unsafe::Pointer))
}

// Zero clears the set s, so that it contains no CPUs.
export function (s: &CPUSet).zero() {
    clear(s[..])
}

// Fill adds all possible CPU bits to the set s. On Linux, [SchedSetaffinity]
// will silently ignore any invalid CPU bits in [CPUSet] so this is an
// efficient way of resetting the CPU affinity of a process.
export function (s: &CPUSet).fill() {
    cpu_mask_fill(s[..])
}

function cpu_bits_index(cpu: integer) -> integer {
    return cpu / NCPUBITS
}

function cpu_bits_mask(cpu: integer) -> CpuMask {
    return ((1 << ((cpu as uint) % NCPUBITS)) as CpuMask)
}

function cpu_mask_fill(mutable s: [CpuMask]) {
    for i in 0..<s.length() {
        s[i] = ~(0 as CpuMask)
    }
}

function cpu_mask_set(mutable s: [CpuMask], cpu: integer) {
    let i = cpu_bits_index(cpu)
    if i < s.length() {
        s[i] |= cpu_bits_mask(cpu)
    }
}

function cpu_mask_clear(mutable s: [CpuMask], cpu: integer) {
    let i = cpu_bits_index(cpu)
    if i < s.length() {
        s[i] &= ~cpu_bits_mask(cpu)
    }
}

function cpu_mask_is_set(s: [CpuMask], cpu: integer) -> boolean {
    let i = cpu_bits_index(cpu)
    if i < s.length() {
        return (s[i] & cpu_bits_mask(cpu)) != 0
    }
    return false
}

function cpu_mask_count(s: [CpuMask]) -> integer {
    let mutable c = 0
    for b in s {
        c += bits::ones_count64((b as uint64))
    }
    return c
}

// Set adds cpu to the set s. If cpu is out of bounds for s, no action is taken.
export function (s: &CPUSet).set(cpu: integer) {
    cpu_mask_set(s[..], cpu)
}

// Clear removes cpu from the set s. If cpu is out of bounds for s, no action is taken.
export function (s: &CPUSet).clear(cpu: integer) {
    cpu_mask_clear(s[..], cpu)
}

// IsSet reports whether cpu is in the set s.
export function (s: &CPUSet).is_set(cpu: integer) -> boolean {
    return cpu_mask_is_set(s[..], cpu)
}

// Count returns the number of CPUs in the set s.
export function (s: &CPUSet).count() -> integer {
    return cpu_mask_count(s[..])
}

// NewCPUSet creates a CPU affinity mask capable of representing CPU IDs
// up to maxCPU (exclusive).
export function new_cpu_set(max_cpu: integer) -> CPUSetDynamic {
    let mutable num_masks = ((max_cpu + NCPUBITS) - 1) / NCPUBITS
    if num_masks == 0 {
        num_masks = 1
    }
    return make(CPUSetDynamic, num_masks)
}

// Zero clears the set s, so that it contains no CPUs.
export function (s: CPUSetDynamic).zero() {
    clear(s)
}

// Fill adds all possible CPU bits to the set s. On Linux, [SchedSetaffinityDynamic]
// will silently ignore any invalid CPU bits in [CPUSetDynamic] so this is an
// efficient way of resetting the CPU affinity of a process.
export function (s: CPUSetDynamic).fill() {
    cpu_mask_fill(s)
}

// Set adds cpu to the set s. If cpu is out of bounds for s, no action is taken.
export function (s: CPUSetDynamic).set(cpu: integer) {
    cpu_mask_set(s, cpu)
}

// Clear removes cpu from the set s. If cpu is out of bounds for s, no action is taken.
export function (s: CPUSetDynamic).clear(cpu: integer) {
    cpu_mask_clear(s, cpu)
}

// IsSet reports whether cpu is in the set s.
export function (s: CPUSetDynamic).is_set(cpu: integer) -> boolean {
    return cpu_mask_is_set(s, cpu)
}

// Count returns the number of CPUs in the set s.
export function (s: CPUSetDynamic).count() -> integer {
    return cpu_mask_count(s)
}

function (s: CPUSetDynamic).size_1() -> uintptr {
    return (s.length() as uintptr) * unsafe::sizeof((0 as CpuMask))
}

function (s: CPUSetDynamic).pointer() -> unsafe::Pointer {
    if s.length() == 0 {
        return nil
    }
    return ((&s[0]) as unsafe::Pointer)
}

// SchedGetaffinityDynamic gets the CPU affinity mask of the thread specified by pid.
// If pid is 0 the calling thread is used.
//
// If the set is smaller than the size of the affinity mask used by the kernel,
// [EINVAL] is returned.
export function sched_getaffinity_dynamic(pid: integer, set: CPUSetDynamic) -> Error {
    return sched_affinity(SYS_SCHED_GETAFFINITY, pid, set.size_1(), set.pointer())
}

// SchedSetaffinityDynamic sets the CPU affinity mask of the thread specified by pid.
// If pid is 0 the calling thread is used.
export function sched_setaffinity_dynamic(pid: integer, set: CPUSetDynamic) -> Error {
    return sched_affinity(SYS_SCHED_SETAFFINITY, pid, set.size_1(), set.pointer())
}
