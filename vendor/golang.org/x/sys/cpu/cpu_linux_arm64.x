// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cpu

import strings
import syscall

// HWCAP/HWCAP2 bits. These are exposed by Linux.
const HWCAP_FP = 1 << 0
const HWCAP_ASIMD = 1 << 1
const HWCAP_EVTSTRM = 1 << 2
const HWCAP_AES = 1 << 3
const HWCAP_PMULL = 1 << 4
const HWCAP_SHA1 = 1 << 5
const HWCAP_SHA2 = 1 << 6
const HWCAP_CRC32 = 1 << 7
const HWCAP_ATOMICS = 1 << 8
const HWCAP_FPHP = 1 << 9
const HWCAP_ASIMDHP = 1 << 10
const HWCAP_CPUID = 1 << 11
const HWCAP_ASIMDRDM = 1 << 12
const HWCAP_JSCVT = 1 << 13
const HWCAP_FCMA = 1 << 14
const HWCAP_LRCPC = 1 << 15
const HWCAP_DCPOP = 1 << 16
const HWCAP_SHA3 = 1 << 17
const HWCAP_SM3 = 1 << 18
const HWCAP_SM4 = 1 << 19
const HWCAP_ASIMDDP = 1 << 20
const HWCAP_SHA512 = 1 << 21
const HWCAP_SVE = 1 << 22
const HWCAP_ASIMDFHM = 1 << 23
const HWCAP_DIT = 1 << 24
const HWCAP2_SVE2 = 1 << 1
const HWCAP2_I8_MM = 1 << 13

// linuxKernelCanEmulateCPUID reports whether we're running
// on Linux 4.11+. Ideally we'd like to ask the question about
// whether the current kernel contains
// https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=77c97b4ee21290f5f083173d957843b615abbff2
// but the version number will have to do.
function linux_kernel_can_emulate_cpuid() -> boolean {
    let un: syscall::Utsname = syscall::Utsname {}
    syscall::uname(&un)
    let sb: strings::Builder = strings::Builder {}
    for b in un.release[..] {
        if b == 0 {
            break
        }
        sb.write_byte((b as byte))
    }
    let (major, minor, _, ok) = parse_release(sb.string())
    return ok and ((major > 4) or ((major == 4) and (minor >= 11)))
}

function doinit() {
    {
        let err = read_hwcap()
        if err != nil {
            if linux_kernel_can_emulate_cpuid() {
                read_arm64_registers()
            } else {
                read_linux_proc_cpu_info()
            }
            return
        }
    }
    arm64.has_fp = is_set(hw_cap, HWCAP_FP)
    arm64.has_asimd = is_set(hw_cap, HWCAP_ASIMD)
    arm64.has_evtstrm = is_set(hw_cap, HWCAP_EVTSTRM)
    arm64.has_aes = is_set(hw_cap, HWCAP_AES)
    arm64.has_pmull = is_set(hw_cap, HWCAP_PMULL)
    arm64.has_sha1 = is_set(hw_cap, HWCAP_SHA1)
    arm64.has_sha2 = is_set(hw_cap, HWCAP_SHA2)
    arm64.has_crc32 = is_set(hw_cap, HWCAP_CRC32)
    arm64.has_atomics = is_set(hw_cap, HWCAP_ATOMICS)
    arm64.has_fphp = is_set(hw_cap, HWCAP_FPHP)
    arm64.has_asimdhp = is_set(hw_cap, HWCAP_ASIMDHP)
    arm64.has_cpuid = is_set(hw_cap, HWCAP_CPUID)
    arm64.has_asimdrdm = is_set(hw_cap, HWCAP_ASIMDRDM)
    arm64.has_jscvt = is_set(hw_cap, HWCAP_JSCVT)
    arm64.has_fcma = is_set(hw_cap, HWCAP_FCMA)
    arm64.has_lrcpc = is_set(hw_cap, HWCAP_LRCPC)
    arm64.has_dcpop = is_set(hw_cap, HWCAP_DCPOP)
    arm64.has_sha3 = is_set(hw_cap, HWCAP_SHA3)
    arm64.has_sm3 = is_set(hw_cap, HWCAP_SM3)
    arm64.has_sm4 = is_set(hw_cap, HWCAP_SM4)
    arm64.has_asimddp = is_set(hw_cap, HWCAP_ASIMDDP)
    arm64.has_sha512 = is_set(hw_cap, HWCAP_SHA512)
    arm64.has_sve = is_set(hw_cap, HWCAP_SVE)
    arm64.has_asimdfhm = is_set(hw_cap, HWCAP_ASIMDFHM)
    arm64.has_dit = is_set(hw_cap, HWCAP_DIT)
    arm64.has_sve2 = is_set(hw_cap2, HWCAP2_SVE2)
    arm64.has_i8_mm = is_set(hw_cap2, HWCAP2_I8_MM)
}

function is_set(hwc: uint, value: uint) -> boolean {
    return (hwc & value) != 0
}
