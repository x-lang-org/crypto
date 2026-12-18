// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module bidi

import unicode.utf8

// Properties provides access to BiDi properties of runes.
export struct Properties {
    entry: uint8,
    last: uint8,
}

let trie = new_bidi_trie(0)

// Class returns the Bidi class for p.
export function (p: Properties).class() -> Class {
    let mutable c = ((p.entry & 0x0F) as Class)
    if c == CONTROL {
        c = control_byte_to_class[p.last & 0xF]
    }
    return c
}

// IsBracket reports whether the rune is a bracket.
export function (p: Properties).is_bracket() -> boolean {
    return (p.entry & 0xF0) != 0
}

// IsOpeningBracket reports whether the rune is an opening bracket.
// IsBracket must return true.
export function (p: Properties).is_opening_bracket() -> boolean {
    return (p.entry & OPEN_MASK) != 0
}

// TODO: find a better API and expose.
function (p: Properties).reverse_bracket(r: character) -> character {
    return xor_masks[p.entry >> XOR_MASK_SHIFT] ^ r
}

let control_byte_to_class = ([Class; 16]) { 0xD: LRO, 0xE: RLO, 0xA: LRE, 0xB: RLE, 0xC: PDF, 0x6: LRI, 0x7: RLI, 0x8: FSI, 0x9: PDI }

// LookupRune returns properties for r.
export function lookup_rune(r: character) -> (Properties, integer) {
    let buf: [byte; 4] = ([byte; 4])::zero()
    let n = utf8::encode_rune(buf[..], r)
    return lookup(buf[..<n])
}

// Lookup returns properties for the first rune in s and the width in bytes of
// its encoding. The size will be 0 if s does not hold enough bytes to complete
// the encoding.
export function lookup(s: [byte]) -> (Properties, integer) {
    let c0 = s[0]
    when {
        (c0 < 0x80) => {
            return (Properties { entry: bidi_values[c0] }, 1)
        }
        (c0 < 0xC2) => {
            return (Properties {}, 1)
        }
        (c0 < 0xE0) => {
            if s.length() < 2 {
                return (Properties {}, 0)
            }
            let mutable i = bidi_index[c0]
            let c1 = s[1]
            if (c1 < 0x80) or (0xC0 <= c1) {
                return (Properties {}, 1)
            }
            return (Properties { entry: trie.lookup_value((i as uint32), c1) }, 2)
        }
        (c0 < 0xF0) => {
            if s.length() < 3 {
                return (Properties {}, 0)
            }
            let mutable i_1 = bidi_index[c0]
            let c1_1 = s[1]
            if (c1_1 < 0x80) or (0xC0 <= c1_1) {
                return (Properties {}, 1)
            }
            let mutable o = ((i_1 as uint32) << 6) + (c1_1 as uint32)
            i_1 = bidi_index[o]
            let c2 = s[2]
            if (c2 < 0x80) or (0xC0 <= c2) {
                return (Properties {}, 1)
            }
            return (Properties { entry: trie.lookup_value((i_1 as uint32), c2), last: c2 }, 3)
        }
        (c0 < 0xF8) => {
            if s.length() < 4 {
                return (Properties {}, 0)
            }
            let mutable i_2 = bidi_index[c0]
            let c1_2 = s[1]
            if (c1_2 < 0x80) or (0xC0 <= c1_2) {
                return (Properties {}, 1)
            }
            let mutable o_1 = ((i_2 as uint32) << 6) + (c1_2 as uint32)
            i_2 = bidi_index[o_1]
            let c2_1 = s[2]
            if (c2_1 < 0x80) or (0xC0 <= c2_1) {
                return (Properties {}, 1)
            }
            o_1 = ((i_2 as uint32) << 6) + (c2_1 as uint32)
            i_2 = bidi_index[o_1]
            let c3 = s[3]
            if (c3 < 0x80) or (0xC0 <= c3) {
                return (Properties {}, 1)
            }
            return (Properties { entry: trie.lookup_value((i_2 as uint32), c3) }, 4)
        }
    }
    return (Properties {}, 1)
}

// LookupString returns properties for the first rune in s and the width in
// bytes of its encoding. The size will be 0 if s does not hold enough bytes to
// complete the encoding.
export function lookup_string(s: string) -> (Properties, integer) {
    let c0 = s[0]
    when {
        (c0 < 0x80) => {
            return (Properties { entry: bidi_values[c0] }, 1)
        }
        (c0 < 0xC2) => {
            return (Properties {}, 1)
        }
        (c0 < 0xE0) => {
            if s.length() < 2 {
                return (Properties {}, 0)
            }
            let mutable i = bidi_index[c0]
            let c1 = s[1]
            if (c1 < 0x80) or (0xC0 <= c1) {
                return (Properties {}, 1)
            }
            return (Properties { entry: trie.lookup_value((i as uint32), c1) }, 2)
        }
        (c0 < 0xF0) => {
            if s.length() < 3 {
                return (Properties {}, 0)
            }
            let mutable i_1 = bidi_index[c0]
            let c1_1 = s[1]
            if (c1_1 < 0x80) or (0xC0 <= c1_1) {
                return (Properties {}, 1)
            }
            let mutable o = ((i_1 as uint32) << 6) + (c1_1 as uint32)
            i_1 = bidi_index[o]
            let c2 = s[2]
            if (c2 < 0x80) or (0xC0 <= c2) {
                return (Properties {}, 1)
            }
            return (Properties { entry: trie.lookup_value((i_1 as uint32), c2), last: c2 }, 3)
        }
        (c0 < 0xF8) => {
            if s.length() < 4 {
                return (Properties {}, 0)
            }
            let mutable i_2 = bidi_index[c0]
            let c1_2 = s[1]
            if (c1_2 < 0x80) or (0xC0 <= c1_2) {
                return (Properties {}, 1)
            }
            let mutable o_1 = ((i_2 as uint32) << 6) + (c1_2 as uint32)
            i_2 = bidi_index[o_1]
            let c2_1 = s[2]
            if (c2_1 < 0x80) or (0xC0 <= c2_1) {
                return (Properties {}, 1)
            }
            o_1 = ((i_2 as uint32) << 6) + (c2_1 as uint32)
            i_2 = bidi_index[o_1]
            let c3 = s[3]
            if (c3 < 0x80) or (0xC0 <= c3) {
                return (Properties {}, 1)
            }
            return (Properties { entry: trie.lookup_value((i_2 as uint32), c3) }, 4)
        }
    }
    return (Properties {}, 1)
}
