// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package cpu implements processor feature detection for
// various CPU architectures.

module cpu

import os
import strings

// Initialized reports whether the CPU features were initialized.
//
// For some GOOS/GOARCH combinations initialization of the CPU features depends
// on reading an operating specific file, e.g. /proc/self/auxv on linux/arm
// Initialized will report false if reading the file fails.
export let mutable initialized: boolean

// CacheLinePad is used to pad structs to avoid false sharing.
export struct CacheLinePad {
    _: [byte; CACHE_LINE_SIZE],
}

// X86 contains the supported CPU features of the
// current X86/AMD64 platform. If the current platform
// is not X86/AMD64 then all feature flags are false.
//
// X86 is padded to avoid false sharing. Further the HasAVX
// and HasAVX2 are only set if the OS supports XMM and YMM
// registers in addition to the CPUID feature bit being set.
export let mutable x86: struct { _: CacheLinePad, export has_aes: boolean `json:"HasAES" xml:"HasAES,xdefault"`, export has_adx: boolean `json:"HasADX" xml:"HasADX,xdefault"`, export has_avx: boolean `json:"HasAVX" xml:"HasAVX,xdefault"`, export has_avx2: boolean `json:"HasAVX2" xml:"HasAVX2,xdefault"`, export has_avx512: boolean `json:"HasAVX512" xml:"HasAVX512,xdefault"`, export has_avx512_f: boolean `json:"HasAVX512F" xml:"HasAVX512F,xdefault"`, export has_avx512_cd: boolean `json:"HasAVX512CD" xml:"HasAVX512CD,xdefault"`, export has_avx512_er: boolean `json:"HasAVX512ER" xml:"HasAVX512ER,xdefault"`, export has_avx512_pf: boolean `json:"HasAVX512PF" xml:"HasAVX512PF,xdefault"`, export has_avx512_vl: boolean `json:"HasAVX512VL" xml:"HasAVX512VL,xdefault"`, export has_avx512_bw: boolean `json:"HasAVX512BW" xml:"HasAVX512BW,xdefault"`, export has_avx512_dq: boolean `json:"HasAVX512DQ" xml:"HasAVX512DQ,xdefault"`, export has_avx512_ifma: boolean `json:"HasAVX512IFMA" xml:"HasAVX512IFMA,xdefault"`, export has_avx512_vbmi: boolean `json:"HasAVX512VBMI" xml:"HasAVX512VBMI,xdefault"`, export has_avx5124_vnniw: boolean `json:"HasAVX5124VNNIW" xml:"HasAVX5124VNNIW,xdefault"`, export has_avx5124_fmaps: boolean `json:"HasAVX5124FMAPS" xml:"HasAVX5124FMAPS,xdefault"`, export has_avx512_vpopcntdq: boolean `json:"HasAVX512VPOPCNTDQ" xml:"HasAVX512VPOPCNTDQ,xdefault"`, export has_avx512_vpclmulqdq: boolean `json:"HasAVX512VPCLMULQDQ" xml:"HasAVX512VPCLMULQDQ,xdefault"`, export has_avx512_vnni: boolean `json:"HasAVX512VNNI" xml:"HasAVX512VNNI,xdefault"`, export has_avx512_gfni: boolean `json:"HasAVX512GFNI" xml:"HasAVX512GFNI,xdefault"`, export has_avx512_vaes: boolean `json:"HasAVX512VAES" xml:"HasAVX512VAES,xdefault"`, export has_avx512_vbmi2: boolean `json:"HasAVX512VBMI2" xml:"HasAVX512VBMI2,xdefault"`, export has_avx512_bitalg: boolean `json:"HasAVX512BITALG" xml:"HasAVX512BITALG,xdefault"`, export has_avx512_bf16: boolean `json:"HasAVX512BF16" xml:"HasAVX512BF16,xdefault"`, export has_amx_tile: boolean `json:"HasAMXTile" xml:"HasAMXTile,xdefault"`, export has_amx_int8: boolean `json:"HasAMXInt8" xml:"HasAMXInt8,xdefault"`, export has_amxbf16: boolean `json:"HasAMXBF16" xml:"HasAMXBF16,xdefault"`, export has_bmi1: boolean `json:"HasBMI1" xml:"HasBMI1,xdefault"`, export has_bmi2: boolean `json:"HasBMI2" xml:"HasBMI2,xdefault"`, export has_cx16: boolean `json:"HasCX16" xml:"HasCX16,xdefault"`, export has_erms: boolean `json:"HasERMS" xml:"HasERMS,xdefault"`, export has_f16_c: boolean `json:"HasF16C" xml:"HasF16C,xdefault"`, export has_fma: boolean `json:"HasFMA" xml:"HasFMA,xdefault"`, export has_lahf: boolean `json:"HasLAHF" xml:"HasLAHF,xdefault"`, export has_lzcnt: boolean `json:"HasLZCNT" xml:"HasLZCNT,xdefault"`, export has_movbe: boolean `json:"HasMOVBE" xml:"HasMOVBE,xdefault"`, export has_osxsave: boolean `json:"HasOSXSAVE" xml:"HasOSXSAVE,xdefault"`, export has_pclmulqdq: boolean `json:"HasPCLMULQDQ" xml:"HasPCLMULQDQ,xdefault"`, export has_popcnt: boolean `json:"HasPOPCNT" xml:"HasPOPCNT,xdefault"`, export has_rdrand: boolean `json:"HasRDRAND" xml:"HasRDRAND,xdefault"`, export has_rdseed: boolean `json:"HasRDSEED" xml:"HasRDSEED,xdefault"`, export has_sse2: boolean `json:"HasSSE2" xml:"HasSSE2,xdefault"`, export has_sse3: boolean `json:"HasSSE3" xml:"HasSSE3,xdefault"`, export has_ssse3: boolean `json:"HasSSSE3" xml:"HasSSSE3,xdefault"`, export has_sse41: boolean `json:"HasSSE41" xml:"HasSSE41,xdefault"`, export has_sse42: boolean `json:"HasSSE42" xml:"HasSSE42,xdefault"`, export has_avxifma: boolean `json:"HasAVXIFMA" xml:"HasAVXIFMA,xdefault"`, export has_avxvnni: boolean `json:"HasAVXVNNI" xml:"HasAVXVNNI,xdefault"`, export has_avxvnni_int8: boolean `json:"HasAVXVNNIInt8" xml:"HasAVXVNNIInt8,xdefault"`, export has_vpclmulqdq: boolean `json:"HasVPCLMULQDQ" xml:"HasVPCLMULQDQ,xdefault"`, export has_xsave: boolean `json:"HasXSAVE" xml:"HasXSAVE,xdefault"`, _: CacheLinePad }

// ARM64 contains the supported CPU features of the
// current ARMv8(aarch64) platform. If the current platform
// is not arm64 then all feature flags are false.
export let mutable arm64: struct { _: CacheLinePad, export has_fp: boolean `json:"HasFP" xml:"HasFP,xdefault"`, export has_asimd: boolean `json:"HasASIMD" xml:"HasASIMD,xdefault"`, export has_evtstrm: boolean `json:"HasEVTSTRM" xml:"HasEVTSTRM,xdefault"`, export has_aes: boolean `json:"HasAES" xml:"HasAES,xdefault"`, export has_pmull: boolean `json:"HasPMULL" xml:"HasPMULL,xdefault"`, export has_sha1: boolean `json:"HasSHA1" xml:"HasSHA1,xdefault"`, export has_sha2: boolean `json:"HasSHA2" xml:"HasSHA2,xdefault"`, export has_crc32: boolean `json:"HasCRC32" xml:"HasCRC32,xdefault"`, export has_atomics: boolean `json:"HasATOMICS" xml:"HasATOMICS,xdefault"`, export has_fphp: boolean `json:"HasFPHP" xml:"HasFPHP,xdefault"`, export has_asimdhp: boolean `json:"HasASIMDHP" xml:"HasASIMDHP,xdefault"`, export has_cpuid: boolean `json:"HasCPUID" xml:"HasCPUID,xdefault"`, export has_asimdrdm: boolean `json:"HasASIMDRDM" xml:"HasASIMDRDM,xdefault"`, export has_jscvt: boolean `json:"HasJSCVT" xml:"HasJSCVT,xdefault"`, export has_fcma: boolean `json:"HasFCMA" xml:"HasFCMA,xdefault"`, export has_lrcpc: boolean `json:"HasLRCPC" xml:"HasLRCPC,xdefault"`, export has_dcpop: boolean `json:"HasDCPOP" xml:"HasDCPOP,xdefault"`, export has_sha3: boolean `json:"HasSHA3" xml:"HasSHA3,xdefault"`, export has_sm3: boolean `json:"HasSM3" xml:"HasSM3,xdefault"`, export has_sm4: boolean `json:"HasSM4" xml:"HasSM4,xdefault"`, export has_asimddp: boolean `json:"HasASIMDDP" xml:"HasASIMDDP,xdefault"`, export has_sha512: boolean `json:"HasSHA512" xml:"HasSHA512,xdefault"`, export has_sve: boolean `json:"HasSVE" xml:"HasSVE,xdefault"`, export has_sve2: boolean `json:"HasSVE2" xml:"HasSVE2,xdefault"`, export has_asimdfhm: boolean `json:"HasASIMDFHM" xml:"HasASIMDFHM,xdefault"`, export has_dit: boolean `json:"HasDIT" xml:"HasDIT,xdefault"`, export has_i8_mm: boolean `json:"HasI8MM" xml:"HasI8MM,xdefault"`, _: CacheLinePad }

// ARM contains the supported CPU features of the current ARM (32-bit) platform.
// All feature flags are false if:
//  1. the current platform is not arm, or
//  2. the current operating system is not Linux.
export let mutable arm: struct { _: CacheLinePad, export has_swp: boolean `json:"HasSWP" xml:"HasSWP,xdefault"`, export has_half: boolean `json:"HasHALF" xml:"HasHALF,xdefault"`, export has_thumb: boolean `json:"HasTHUMB" xml:"HasTHUMB,xdefault"`, export has26_bit: boolean `json:"Has26BIT" xml:"Has26BIT,xdefault"`, export has_fastmul: boolean `json:"HasFASTMUL" xml:"HasFASTMUL,xdefault"`, export has_fpa: boolean `json:"HasFPA" xml:"HasFPA,xdefault"`, export has_vfp: boolean `json:"HasVFP" xml:"HasVFP,xdefault"`, export has_edsp: boolean `json:"HasEDSP" xml:"HasEDSP,xdefault"`, export has_java: boolean `json:"HasJAVA" xml:"HasJAVA,xdefault"`, export has_iwmmxt: boolean `json:"HasIWMMXT" xml:"HasIWMMXT,xdefault"`, export has_crunch: boolean `json:"HasCRUNCH" xml:"HasCRUNCH,xdefault"`, export has_thumbee: boolean `json:"HasTHUMBEE" xml:"HasTHUMBEE,xdefault"`, export has_neon: boolean `json:"HasNEON" xml:"HasNEON,xdefault"`, export has_vf_pv3: boolean `json:"HasVFPv3" xml:"HasVFPv3,xdefault"`, export has_vf_pv3_d16: boolean `json:"HasVFPv3D16" xml:"HasVFPv3D16,xdefault"`, export has_tls: boolean `json:"HasTLS" xml:"HasTLS,xdefault"`, export has_vf_pv4: boolean `json:"HasVFPv4" xml:"HasVFPv4,xdefault"`, export has_idiva: boolean `json:"HasIDIVA" xml:"HasIDIVA,xdefault"`, export has_idivt: boolean `json:"HasIDIVT" xml:"HasIDIVT,xdefault"`, export has_vfpd32: boolean `json:"HasVFPD32" xml:"HasVFPD32,xdefault"`, export has_lpae: boolean `json:"HasLPAE" xml:"HasLPAE,xdefault"`, export has_evtstrm: boolean `json:"HasEVTSTRM" xml:"HasEVTSTRM,xdefault"`, export has_aes: boolean `json:"HasAES" xml:"HasAES,xdefault"`, export has_pmull: boolean `json:"HasPMULL" xml:"HasPMULL,xdefault"`, export has_sha1: boolean `json:"HasSHA1" xml:"HasSHA1,xdefault"`, export has_sha2: boolean `json:"HasSHA2" xml:"HasSHA2,xdefault"`, export has_crc32: boolean `json:"HasCRC32" xml:"HasCRC32,xdefault"`, _: CacheLinePad }

// The booleans in Loong64 contain the correspondingly named cpu feature bit.
// The struct is padded to avoid false sharing.
export let mutable loong64: struct { _: CacheLinePad, export has_lsx: boolean `json:"HasLSX" xml:"HasLSX,xdefault"`, export has_lasx: boolean `json:"HasLASX" xml:"HasLASX,xdefault"`, export has_crc32: boolean `json:"HasCRC32" xml:"HasCRC32,xdefault"`, export has_lamcas: boolean `json:"HasLAMCAS" xml:"HasLAMCAS,xdefault"`, export has_lam_bh: boolean `json:"HasLAM_BH" xml:"HasLAM_BH,xdefault"`, export has_llacq_screl: boolean `json:"HasLLACQ_SCREL" xml:"HasLLACQ_SCREL,xdefault"`, export has_scq: boolean `json:"HasSCQ" xml:"HasSCQ,xdefault"`, export has_dbar_hints: boolean `json:"HasDBAR_HINTS" xml:"HasDBAR_HINTS,xdefault"`, _: CacheLinePad }

// MIPS64X contains the supported CPU features of the current mips64/mips64le
// platforms. If the current platform is not mips64/mips64le or the current
// operating system is not Linux then all feature flags are false.
export let mutable mips64_x: struct { _: CacheLinePad, export has_msa: boolean `json:"HasMSA" xml:"HasMSA,xdefault"`, _: CacheLinePad }

// PPC64 contains the supported CPU features of the current ppc64/ppc64le platforms.
// If the current platform is not ppc64/ppc64le then all feature flags are false.
//
// For ppc64/ppc64le, it is safe to check only for ISA level starting on ISA v3.00,
// since there are no optional categories. There are some exceptions that also
// require kernel support to work (DARN, SCV), so there are feature bits for
// those as well. The struct is padded to avoid false sharing.
export let mutable ppc64: struct { _: CacheLinePad, export has_darn: boolean `json:"HasDARN" xml:"HasDARN,xdefault"`, export has_scv: boolean `json:"HasSCV" xml:"HasSCV,xdefault"`, export is_power8: boolean `json:"IsPOWER8" xml:"IsPOWER8,xdefault"`, export is_power9: boolean `json:"IsPOWER9" xml:"IsPOWER9,xdefault"`, export is_power10: boolean `json:"IsPOWER10" xml:"IsPOWER10,xdefault"`, _: CacheLinePad }

// S390X contains the supported CPU features of the current IBM Z
// (s390x) platform. If the current platform is not IBM Z then all
// feature flags are false.
//
// S390X is padded to avoid false sharing. Further HasVX is only set
// if the OS supports vector registers in addition to the STFLE
// feature bit being set.
export let mutable s390_x: struct { _: CacheLinePad, export has_zarch: boolean `json:"HasZARCH" xml:"HasZARCH,xdefault"`, export has_stfle: boolean `json:"HasSTFLE" xml:"HasSTFLE,xdefault"`, export has_ldisp: boolean `json:"HasLDISP" xml:"HasLDISP,xdefault"`, export has_eimm: boolean `json:"HasEIMM" xml:"HasEIMM,xdefault"`, export has_dfp: boolean `json:"HasDFP" xml:"HasDFP,xdefault"`, export has_etf3_eh: boolean `json:"HasETF3EH" xml:"HasETF3EH,xdefault"`, export has_msa: boolean `json:"HasMSA" xml:"HasMSA,xdefault"`, export has_aes: boolean `json:"HasAES" xml:"HasAES,xdefault"`, export has_aescbc: boolean `json:"HasAESCBC" xml:"HasAESCBC,xdefault"`, export has_aesctr: boolean `json:"HasAESCTR" xml:"HasAESCTR,xdefault"`, export has_aesgcm: boolean `json:"HasAESGCM" xml:"HasAESGCM,xdefault"`, export has_ghash: boolean `json:"HasGHASH" xml:"HasGHASH,xdefault"`, export has_sha1: boolean `json:"HasSHA1" xml:"HasSHA1,xdefault"`, export has_sha256: boolean `json:"HasSHA256" xml:"HasSHA256,xdefault"`, export has_sha512: boolean `json:"HasSHA512" xml:"HasSHA512,xdefault"`, export has_sha3: boolean `json:"HasSHA3" xml:"HasSHA3,xdefault"`, export has_vx: boolean `json:"HasVX" xml:"HasVX,xdefault"`, export has_vxe: boolean `json:"HasVXE" xml:"HasVXE,xdefault"`, _: CacheLinePad }

// RISCV64 contains the supported CPU features and performance characteristics for riscv64
// platforms. The booleans in RISCV64, with the exception of HasFastMisaligned, indicate
// the presence of RISC-V extensions.
//
// It is safe to assume that all the RV64G extensions are supported and so they are omitted from
// this structure. As riscv64 Go programs require at least RV64G, the code that populates
// this structure cannot run successfully if some of the RV64G extensions are missing.
// The struct is padded to avoid false sharing.
export let mutable riscv64: struct { _: CacheLinePad, export has_fast_misaligned: boolean `json:"HasFastMisaligned" xml:"HasFastMisaligned,xdefault"`, export has_c: boolean `json:"HasC" xml:"HasC,xdefault"`, export has_v: boolean `json:"HasV" xml:"HasV,xdefault"`, export has_zba: boolean `json:"HasZba" xml:"HasZba,xdefault"`, export has_zbb: boolean `json:"HasZbb" xml:"HasZbb,xdefault"`, export has_zbs: boolean `json:"HasZbs" xml:"HasZbs,xdefault"`, export has_zbc: boolean `json:"HasZbc" xml:"HasZbc,xdefault"`, export has_zvbb: boolean `json:"HasZvbb" xml:"HasZvbb,xdefault"`, export has_zvbc: boolean `json:"HasZvbc" xml:"HasZvbc,xdefault"`, export has_zvkb: boolean `json:"HasZvkb" xml:"HasZvkb,xdefault"`, export has_zvkt: boolean `json:"HasZvkt" xml:"HasZvkt,xdefault"`, export has_zvkg: boolean `json:"HasZvkg" xml:"HasZvkg,xdefault"`, export has_zvkn: boolean `json:"HasZvkn" xml:"HasZvkn,xdefault"`, export has_zvknc: boolean `json:"HasZvknc" xml:"HasZvknc,xdefault"`, export has_zvkng: boolean `json:"HasZvkng" xml:"HasZvkng,xdefault"`, export has_zvks: boolean `json:"HasZvks" xml:"HasZvks,xdefault"`, export has_zvksc: boolean `json:"HasZvksc" xml:"HasZvksc,xdefault"`, export has_zvksg: boolean `json:"HasZvksg" xml:"HasZvksg,xdefault"`, export vlenb: uint `json:"VLENB" xml:"VLENB,xdefault"`, _: CacheLinePad }

// doDerived, if non-nil, is called after processing GODEBUG to set "derived"
// feature flags.
let mutable do_derived: () -> unit

function init() {
    arch_init()
    init_options()
    process_options()
    if do_derived != nil {
        do_derived()
    }
}

// options contains the cpu debug options that can be used in GODEBUG.
// Options are arch dependent and are added by the arch specific initOptions functions.
// Features that are mandatory for the specific GOARCH should have the Required field set
// (e.g. SSE2 on amd64).
let mutable options: [Option]

// Option names should be lower case. e.g. avx instead of AVX.
struct Option {
    export name: string `json:"Name" xml:"Name,xdefault"`,
    export feature: &boolean `json:"Feature" xml:"Feature,xdefault"`,
    export specified: boolean `json:"Specified" xml:"Specified,xdefault"`,
    export enable: boolean `json:"Enable" xml:"Enable,xdefault"`,
    export required: boolean `json:"Required" xml:"Required,xdefault"`,
}

function process_options() {
    let mutable env = os::getenv("GODEBUG")
    label 'field:
    while env != "" {
        let mutable field = ""
        let mutable i = strings::index_byte(env, ',')
        if i < 0 {
            (field, env) = (env, "")
        } else {
            (field, env) = (env[..<i], env[i + 1..])
        }
        if (field.length() < 4) or (field[..<4] != "cpu.") {
            continue
        }
        i = strings::index_byte(field, '=')
        if i < 0 {
            print("GODEBUG sys/cpu: no value specified for \"", field, "\"\n")
            continue
        }
        let (key, value) = (field[4..<i], field[i + 1..])
        let mutable enable: boolean = false
        when value is {
            "on" => {
                enable = true
            }
            "off" => {
                enable = false
            }
            _ => {
                print("GODEBUG sys/cpu: value \"", value, "\" not supported for cpu option \"", key, "\"\n")
                continue 'field
            }
        }
        if key == "all" {
            for i_1 in 0..<options.length() {
                options[i_1].specified = true
                options[i_1].enable = enable or options[i_1].required
            }
            continue 'field
        }
        for i_2 in 0..<options.length() {
            if options[i_2].name == key {
                options[i_2].specified = true
                options[i_2].enable = enable
                continue 'field
            }
        }
        print("GODEBUG sys/cpu: unknown cpu feature \"", key, "\"\n")
    }
    for o in options {
        if not o.specified {
            continue
        }
        if o.enable and not *o.feature {
            print("GODEBUG sys/cpu: can not enable \"", o.name, "\", missing CPU support\n")
            continue
        }
        if not o.enable and o.required {
            print("GODEBUG sys/cpu: can not disable \"", o.name, "\", required CPU feature\n")
            continue
        }
        *o.feature = o.enable
    }
}
