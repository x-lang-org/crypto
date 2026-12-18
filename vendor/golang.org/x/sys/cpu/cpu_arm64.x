// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cpu

import runtime

// cacheLineSize is used to prevent false sharing of cache lines.
// We choose 128 because Apple Silicon, a.k.a. M1, has 128-byte cache line size.
// It doesn't cost much and is much more future-proof.
const CACHE_LINE_SIZE = 128

function init_options() {
    options = ([Option]) { Option { name: "fp", feature: &arm64.has_fp }, Option { name: "asimd", feature: &arm64.has_asimd }, Option { name: "evstrm", feature: &arm64.has_evtstrm }, Option { name: "aes", feature: &arm64.has_aes }, Option { name: "fphp", feature: &arm64.has_fphp }, Option { name: "jscvt", feature: &arm64.has_jscvt }, Option { name: "lrcpc", feature: &arm64.has_lrcpc }, Option { name: "pmull", feature: &arm64.has_pmull }, Option { name: "sha1", feature: &arm64.has_sha1 }, Option { name: "sha2", feature: &arm64.has_sha2 }, Option { name: "sha3", feature: &arm64.has_sha3 }, Option { name: "sha512", feature: &arm64.has_sha512 }, Option { name: "sm3", feature: &arm64.has_sm3 }, Option { name: "sm4", feature: &arm64.has_sm4 }, Option { name: "sve", feature: &arm64.has_sve }, Option { name: "sve2", feature: &arm64.has_sve2 }, Option { name: "crc32", feature: &arm64.has_crc32 }, Option { name: "atomics", feature: &arm64.has_atomics }, Option { name: "asimdhp", feature: &arm64.has_asimdhp }, Option { name: "cpuid", feature: &arm64.has_cpuid }, Option { name: "asimrdm", feature: &arm64.has_asimdrdm }, Option { name: "fcma", feature: &arm64.has_fcma }, Option { name: "dcpop", feature: &arm64.has_dcpop }, Option { name: "asimddp", feature: &arm64.has_asimddp }, Option { name: "asimdfhm", feature: &arm64.has_asimdfhm }, Option { name: "dit", feature: &arm64.has_dit }, Option { name: "i8mm", feature: &arm64.has_i8_mm } }
}

function arch_init() {
    if runtime::GOOS == "freebsd" {
        read_arm64_registers()
    } else {
        doinit()
    }
}

// setMinimalFeatures fakes the minimal ARM64 features expected by
// TestARM64minimalFeatures.
function set_minimal_features() {
    arm64.has_asimd = true
    arm64.has_fp = true
}

function read_arm64_registers() {
    initialized = true
    parse_arm64_system_registers(getisar0(), getisar1(), getpfr0())
}

function parse_arm64_system_registers(isar0: uint64, isar1: uint64, pfr0: uint64) {
    when extract_bits(isar0, 4, 7) is {
        1 => {
            arm64.has_aes = true
        }
        2 => {
            arm64.has_aes = true
            arm64.has_pmull = true
        }
    }
    when extract_bits(isar0, 8, 11) is {
        1 => {
            arm64.has_sha1 = true
        }
    }
    when extract_bits(isar0, 12, 15) is {
        1 => {
            arm64.has_sha2 = true
        }
        2 => {
            arm64.has_sha2 = true
            arm64.has_sha512 = true
        }
    }
    when extract_bits(isar0, 16, 19) is {
        1 => {
            arm64.has_crc32 = true
        }
    }
    when extract_bits(isar0, 20, 23) is {
        2 => {
            arm64.has_atomics = true
        }
    }
    when extract_bits(isar0, 28, 31) is {
        1 => {
            arm64.has_asimdrdm = true
        }
    }
    when extract_bits(isar0, 32, 35) is {
        1 => {
            arm64.has_sha3 = true
        }
    }
    when extract_bits(isar0, 36, 39) is {
        1 => {
            arm64.has_sm3 = true
        }
    }
    when extract_bits(isar0, 40, 43) is {
        1 => {
            arm64.has_sm4 = true
        }
    }
    when extract_bits(isar0, 44, 47) is {
        1 => {
            arm64.has_asimddp = true
        }
    }
    when extract_bits(isar1, 0, 3) is {
        1 => {
            arm64.has_dcpop = true
        }
    }
    when extract_bits(isar1, 12, 15) is {
        1 => {
            arm64.has_jscvt = true
        }
    }
    when extract_bits(isar1, 16, 19) is {
        1 => {
            arm64.has_fcma = true
        }
    }
    when extract_bits(isar1, 20, 23) is {
        1 => {
            arm64.has_lrcpc = true
        }
    }
    when extract_bits(isar1, 52, 55) is {
        1 => {
            arm64.has_i8_mm = true
        }
    }
    when extract_bits(pfr0, 16, 19) is {
        0 => {
            arm64.has_fp = true
        }
        1 => {
            arm64.has_fp = true
            arm64.has_fphp = true
        }
    }
    when extract_bits(pfr0, 20, 23) is {
        0 => {
            arm64.has_asimd = true
        }
        1 => {
            arm64.has_asimd = true
            arm64.has_asimdhp = true
        }
    }
    when extract_bits(pfr0, 32, 35) is {
        1 => {
            arm64.has_sve = true
            parse_arm64_sve_register(getzfr0())
        }
    }
    when extract_bits(pfr0, 48, 51) is {
        1 => {
            arm64.has_dit = true
        }
    }
}

function parse_arm64_sve_register(zfr0: uint64) {
    when extract_bits(zfr0, 0, 3) is {
        1 => {
            arm64.has_sve2 = true
        }
    }
}

function extract_bits(data: uint64, start: uint, end: uint) -> uint {
    return ((data >> start) as (uint)) & ((1 << ((end - start) + 1)) - 1)
}
