// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module norm

import encoding.binary

const QC_INFO_MASK = 0x3F
const HEADER_LEN_MASK = 0x1F
const HEADER_FLAGS_MASK = 0xE0

// Properties provides access to normalization properties of a rune.
export struct Properties {
    pos: uint8,
    size_field: uint8,
    ccc_field: uint8,
    tccc: uint8,
    n_lead: uint8,
    flags: QcInfo,
    index: uint16,
}

// functions dispatchable per form
type LookupFunc = (b: Input, i: integer) -> Properties

// formInfo holds Form-specific functions and tables.
struct FormInfo {
    form: Form,
    composing: boolean,
    compatibility: boolean,
    info: LookupFunc,
    next_main: IterFunc,
}

let form_table = ([&FormInfo]) { &FormInfo { form: NFC, composing: true, compatibility: false, info: lookup_info_nfc, next_main: next_composed }, &FormInfo { form: NFD, composing: false, compatibility: false, info: lookup_info_nfc, next_main: next_decomposed }, &FormInfo { form: NFKC, composing: true, compatibility: true, info: lookup_info_nfkc, next_main: next_composed }, &FormInfo { form: NFKD, composing: false, compatibility: true, info: lookup_info_nfkc, next_main: next_decomposed } }

// BoundaryBefore returns true if this rune starts a new segment and
// cannot combine with any rune on the left.
export function (p: Properties).boundary_before() -> boolean {
    if (p.ccc_field == 0) and not p.combines_backward() {
        return true
    }
    return false
}

// BoundaryAfter returns true if runes cannot combine with or otherwise
// interact with this or previous runes.
export function (p: Properties).boundary_after() -> boolean {
    return p.is_inert()
}

// We pack quick check data in 6 bits:
//
//	5:    Combines forward  (0 == false, 1 == true)
//	4..3: NFC_QC Yes(00), No (10), or Maybe (11)
//	2:    NFD_QC Yes (0) or No (1). No also means there is a decomposition.
//	1..0: Number of trailing non-starters.
//
// When all 6 bits are zero, the character is inert, meaning it is never
// influenced by normalization.
//
// We set flags to 0x80 (high bit 7 unused in quick check data) to indicate an invalid rune.
type QcInfo = uint8

function (p: Properties).is_invalid() -> boolean {
    return p.flags == 0x80
}

function (p: Properties).is_yes_c() -> boolean {
    return (p.flags & 0x10) == 0
}

function (p: Properties).is_yes_d() -> boolean {
    return (p.flags & 0x4) == 0
}

function (p: Properties).combines_forward() -> boolean {
    return (p.flags & 0x20) != 0
}

function (p: Properties).combines_backward() -> boolean {
    return (p.flags & 0x8) != 0
}

function (p: Properties).has_decomposition() -> boolean {
    return (p.flags & 0x4) != 0
}

function (p: Properties).is_inert() -> boolean {
    return ((p.flags & QC_INFO_MASK) == 0) and (p.ccc_field == 0)
}

function (p: Properties).multi_segment() -> boolean {
    return (p.index >= FIRST_MULTI) and (p.index < END_MULTI)
}

function (p: Properties).n_leading_non_starters() -> uint8 {
    return p.n_lead
}

function (p: Properties).n_trailing_non_starters() -> uint8 {
    return ((p.flags & 0x03) as uint8)
}

// Decomposition returns the decomposition for the underlying rune
// or nil if there is none.
export function (p: Properties).decomposition() -> [byte] {
    if p.index == 0 {
        return nil
    }
    let mutable i = p.index
    let mutable n = decomps[i] & HEADER_LEN_MASK
    if n == 31 {
        n = 33
    }
    i += 1
    return decomps[i..<i + (n as uint16)]
}

// Size returns the length of UTF-8 encoding of the rune.
export function (p: Properties).size() -> integer {
    return (p.size_field as integer)
}

// CCC returns the canonical combining class of the underlying rune.
export function (p: Properties).ccc() -> uint8 {
    if p.index >= FIRST_CCC_ZERO_EXCEPT {
        return 0
    }
    return ccc[p.ccc_field]
}

// LeadCCC returns the CCC of the first rune in the decomposition.
// If there is no decomposition, LeadCCC equals CCC.
export function (p: Properties).lead_ccc() -> uint8 {
    return ccc[p.ccc_field]
}

// TrailCCC returns the CCC of the last rune in the decomposition.
// If there is no decomposition, TrailCCC equals CCC.
export function (p: Properties).trail_ccc() -> uint8 {
    return ccc[p.tccc]
}

const RECOMP_SHIFT = 21

function build_recomp_map() {
    recomp_map = ({uint64: character})::with_capacity(RECOMP_MAP_PACKED.length() / 8)
    let buf: [byte; 8] = ([byte; 8])::zero()
    {
        let mutable i = 0
        while i < RECOMP_MAP_PACKED.length() {
            buf[..].copy_from(RECOMP_MAP_PACKED[i..<i + 8])
            let e = binary::big_endian.uint64(buf[..])
            recomp_map[e >> RECOMP_SHIFT] = ((e & ((1 << RECOMP_SHIFT) - 1)) as character)
            i += 8
        }
    }
}

// combine returns the combined rune or 0 if it doesn't exist.
//
// The caller is responsible for calling
// recompMapOnce.Do(buildRecompMap) sometime before this is called.
function combine(a: character, b: character) -> character {
    let key = ((a as uint64) << RECOMP_SHIFT) | (b as uint64)
    if recomp_map == nil {
        panic("caller error")
    }
    return recomp_map[key]
}

function lookup_info_nfc(b: Input, i: integer) -> Properties {
    let (v, sz) = b.charinfo_nfc(i)
    return comp_info(v, sz)
}

function lookup_info_nfkc(b: Input, i: integer) -> Properties {
    let (v, sz) = b.charinfo_nfkc(i)
    return comp_info(v, sz)
}

// Properties returns properties for the first rune in s.
export function (f: Form).properties(s: [byte]) -> Properties {
    if (f == NFC) or (f == NFD) {
        return comp_info(nfc_data.lookup(s))
    }
    return comp_info(nfkc_data.lookup(s))
}

// PropertiesString returns properties for the first rune in s.
export function (f: Form).properties_string(s: string) -> Properties {
    if (f == NFC) or (f == NFD) {
        return comp_info(nfc_data.lookup_string(s))
    }
    return comp_info(nfkc_data.lookup_string(s))
}

// compInfo converts the information contained in v and sz
// to a Properties.  See the comment at the top of the file
// for more information on the format.
function comp_info(mutable v: uint16, sz: integer) -> Properties {
    if sz == 0 {
        return Properties { flags: 0x80, size_field: 1 }
    }
    if v == 0 {
        return Properties { size_field: (sz as uint8) }
    } else if v >= 0x8000 {
        let mutable p = Properties { size_field: (sz as uint8), ccc_field: (v as uint8), tccc: (v as uint8), flags: ((v >> 8) as QcInfo) & 0x3f }
        if (p.ccc_field > 0) or p.combines_backward() {
            p.n_lead = ((p.flags & 0x3) as uint8)
        }
        return p
    }
    let h = decomps[v]
    let f = (((h & HEADER_FLAGS_MASK) as QcInfo) >> 2) | 0x4
    let mutable p_1 = Properties { size_field: (sz as uint8), flags: f, index: v }
    if v >= FIRST_CCC {
        let mutable n = ((h & HEADER_LEN_MASK) as uint16)
        if n == 31 {
            n = 33
        }
        v += n + 1
        let c = decomps[v]
        p_1.tccc = c >> 2
        p_1.flags |= ((c & 0x3) as QcInfo)
        if v >= FIRST_LEADING_CCC {
            p_1.n_lead = c & 0x3
            if v >= FIRST_STARTER_WITH_N_LEAD {
                p_1.flags &= 0x03
                p_1.index = 0
                return p_1
            }
            p_1.ccc_field = decomps[v + 1]
        }
    }
    return p_1
}
