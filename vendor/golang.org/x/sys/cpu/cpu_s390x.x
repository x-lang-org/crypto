// Copyright 2020 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cpu

const CACHE_LINE_SIZE = 256

function init_options() {
    options = ([Option]) { Option { name: "zarch", feature: &s390_x.has_zarch, required: true }, Option { name: "stfle", feature: &s390_x.has_stfle, required: true }, Option { name: "ldisp", feature: &s390_x.has_ldisp, required: true }, Option { name: "eimm", feature: &s390_x.has_eimm, required: true }, Option { name: "dfp", feature: &s390_x.has_dfp }, Option { name: "etf3eh", feature: &s390_x.has_etf3_eh }, Option { name: "msa", feature: &s390_x.has_msa }, Option { name: "aes", feature: &s390_x.has_aes }, Option { name: "aescbc", feature: &s390_x.has_aescbc }, Option { name: "aesctr", feature: &s390_x.has_aesctr }, Option { name: "aesgcm", feature: &s390_x.has_aesgcm }, Option { name: "ghash", feature: &s390_x.has_ghash }, Option { name: "sha1", feature: &s390_x.has_sha1 }, Option { name: "sha256", feature: &s390_x.has_sha256 }, Option { name: "sha3", feature: &s390_x.has_sha3 }, Option { name: "sha512", feature: &s390_x.has_sha512 }, Option { name: "vx", feature: &s390_x.has_vx }, Option { name: "vxe", feature: &s390_x.has_vxe } }
}

// bitIsSet reports whether the bit at index is set. The bit index
// is in big endian order, so bit index 0 is the leftmost bit.
function bit_is_set(bits: [uint64], index: uint) -> boolean {
    return (bits[index / 64] & ((1 << 63) >> (index % 64))) != 0
}

// facility is a bit index for the named facility.
type Facility = uint8

// mandatory facilities
const ZARCH: Facility = 1
const STFLEF: Facility = 7
const LDISP: Facility = 18
const EIMM: Facility = 21
// miscellaneous facilities
const DFP: Facility = 42
const ETF3EH: Facility = 30
// cryptography facilities
const MSA: Facility = 17
const MSA3: Facility = 76
const MSA4: Facility = 77
const MSA5: Facility = 57
const MSA8: Facility = 146
const MSA9: Facility = 155
// vector facilities
const VX: Facility = 129
const VXE: Facility = 135
const VXE2: Facility = 148

// facilityList contains the result of an STFLE call.
// Bits are numbered in big endian order so the
// leftmost bit (the MSB) is at index 0.
struct FacilityList {
    bits: [uint64; 4],
}

// Has reports whether the given facilities are present.
export function (s: &FacilityList).has(fs: [Facility]...) -> boolean {
    if fs.length() == 0 {
        panic("no facility bits provided")
    }
    for f in fs {
        if not bit_is_set(s.bits[..], (f as uint)) {
            return false
        }
    }
    return true
}

// function is the code for the named cryptographic function.
type Function = uint8

// KM{,A,C,CTR} function codes
const AES128: Function = 18
const AES192: Function = 19
const AES256: Function = 20
// K{I,L}MD function codes
const SHA1: Function = 1
const SHA256: Function = 2
const SHA512: Function = 3
const SHA3_224: Function = 32
const SHA3_256: Function = 33
const SHA3_384: Function = 34
const SHA3_512: Function = 35
const SHAKE128: Function = 36
const SHAKE256: Function = 37
// KLMD function codes
const GHASH: Function = 65

// queryResult contains the result of a Query function
// call. Bits are numbered in big endian order so the
// leftmost bit (the MSB) is at index 0.
struct QueryResult {
    bits: [uint64; 2],
}

// Has reports whether the given functions are present.
export function (q: &QueryResult).has(fns: [Function]...) -> boolean {
    if fns.length() == 0 {
        panic("no function codes provided")
    }
    for f in fns {
        if not bit_is_set(q.bits[..], (f as uint)) {
            return false
        }
    }
    return true
}

function doinit() {
    init_s390_xbase()
    if not have_asm_functions() {
        return
    }
    if s390_x.has_msa {
        let aes = ([Function]) { AES128, AES192, AES256 }
        let (km, kmc) = (km_query(), kmc_query())
        s390_x.has_aes = km.has(aes...)
        s390_x.has_aescbc = kmc.has(aes...)
        if s390_x.has_stfle {
            let facilities = stfle()
            if facilities.has(MSA4) {
                let kmctr = kmctr_query()
                s390_x.has_aesctr = kmctr.has(aes...)
            }
            if facilities.has(MSA8) {
                let kma = kma_query()
                s390_x.has_aesgcm = kma.has(aes...)
            }
        }
        let kimd = kimd_query()
        let klmd = klmd_query()
        s390_x.has_sha1 = kimd.has(SHA1) and klmd.has(SHA1)
        s390_x.has_sha256 = kimd.has(SHA256) and klmd.has(SHA256)
        s390_x.has_sha512 = kimd.has(SHA512) and klmd.has(SHA512)
        s390_x.has_ghash = kimd.has(GHASH)
        let sha3 = ([Function]) { SHA3_224, SHA3_256, SHA3_384, SHA3_512, SHAKE128, SHAKE256 }
        s390_x.has_sha3 = kimd.has(sha3...) and klmd.has(sha3...)
    }
}
