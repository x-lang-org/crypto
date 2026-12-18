// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package bidirule implements the Bidi Rule defined by RFC 5893.
//
// This package is under development. The API may change without notice and
// without preserving backward compatibility.

module bidirule

import errors
import sync
import unicode.utf8
import "golang.org/x/text/transform"
import "golang.org/x/text/unicode/bidi"

// ErrInvalid indicates a label is invalid according to the Bidi Rule.
export let err_invalid = errors::new("bidirule: failed Bidi Rule")

type RuleState = uint8

const RULE_INITIAL: RuleState = 0
const RULE_LTR: RuleState = 1
const RULE_LTR_FINAL: RuleState = 2
const RULE_RTL: RuleState = 3
const RULE_RTL_FINAL: RuleState = 4
const RULE_INVALID: RuleState = 5

struct RuleTransition {
    next: RuleState,
    mask: uint16,
}

let transitions = ([[RuleTransition; 2]]) { RULE_INITIAL: ([RuleTransition; 2]) { RuleTransition { next: RULE_LTR_FINAL, mask: 1 << bidi::L }, RuleTransition { next: RULE_RTL_FINAL, mask: (1 << bidi::R) | (1 << bidi::AL) } }, RULE_RTL: ([RuleTransition; 2]) { RuleTransition { next: RULE_RTL_FINAL, mask: (1 << bidi::R) | (1 << bidi::AL) | (1 << bidi::EN) | (1 << bidi::AN) }, RuleTransition { next: RULE_RTL, mask: (1 << bidi::ES) | (1 << bidi::CS) | (1 << bidi::ET) | (1 << bidi::ON) | (1 << bidi::BN) | (1 << bidi::NSM) } }, RULE_RTL_FINAL: ([RuleTransition; 2]) { RuleTransition { next: RULE_RTL_FINAL, mask: (1 << bidi::R) | (1 << bidi::AL) | (1 << bidi::EN) | (1 << bidi::AN) | (1 << bidi::NSM) }, RuleTransition { next: RULE_RTL, mask: (1 << bidi::ES) | (1 << bidi::CS) | (1 << bidi::ET) | (1 << bidi::ON) | (1 << bidi::BN) } }, RULE_LTR: ([RuleTransition; 2]) { RuleTransition { next: RULE_LTR_FINAL, mask: (1 << bidi::L) | (1 << bidi::EN) }, RuleTransition { next: RULE_LTR, mask: (1 << bidi::ES) | (1 << bidi::CS) | (1 << bidi::ET) | (1 << bidi::ON) | (1 << bidi::BN) | (1 << bidi::NSM) } }, RULE_LTR_FINAL: ([RuleTransition; 2]) { RuleTransition { next: RULE_LTR_FINAL, mask: (1 << bidi::L) | (1 << bidi::EN) | (1 << bidi::NSM) }, RuleTransition { next: RULE_LTR, mask: (1 << bidi::ES) | (1 << bidi::CS) | (1 << bidi::ET) | (1 << bidi::ON) | (1 << bidi::BN) } }, RULE_INVALID: ([RuleTransition; 2]) { RuleTransition { next: RULE_INVALID, mask: 0 }, RuleTransition { next: RULE_INVALID, mask: 0 } } }

// [2.4] In an RTL label, if an EN is present, no AN may be present, and
// vice versa.
const EXCLUSIVE_RTL = (((1 << bidi::EN) | (1 << bidi::AN)) as uint16)

// Direction reports the direction of the given label as defined by RFC 5893.
// The Bidi Rule does not have to be applied to labels of the category
// LeftToRight.
export function direction(b: [byte]) -> bidi::Direction {
    {
        let mutable i = 0
        while i < b.length() {
            let (e, sz) = bidi::lookup(b[i..])
            if sz == 0 {
                i += 1
            }
            let c = e.class()
            if (c == bidi::R) or (c == bidi::AL) or (c == bidi::AN) {
                return bidi::RIGHT_TO_LEFT
            }
            i += sz
        }
    }
    return bidi::LEFT_TO_RIGHT
}

// DirectionString reports the direction of the given label as defined by RFC
// 5893. The Bidi Rule does not have to be applied to labels of the category
// LeftToRight.
export function direction_string(s: string) -> bidi::Direction {
    {
        let mutable i = 0
        while i < s.length() {
            let (e, sz) = bidi::lookup_string(s[i..])
            if sz == 0 {
                i += 1
                continue
            }
            let c = e.class()
            if (c == bidi::R) or (c == bidi::AL) or (c == bidi::AN) {
                return bidi::RIGHT_TO_LEFT
            }
            i += sz
        }
    }
    return bidi::LEFT_TO_RIGHT
}

// Valid reports whether b conforms to the BiDi rule.
export function valid(b: [byte]) -> boolean {
    let t: Transformer = Transformer {}
    {
        let (n, ok) = t.advance(b)
        if not ok or (n < b.length()) {
            return false
        }
    }
    return t.is_final()
}

// ValidString reports whether s conforms to the BiDi rule.
export function valid_string(s: string) -> boolean {
    let t: Transformer = Transformer {}
    {
        let (n, ok) = t.advance_string(s)
        if not ok or (n < s.length()) {
            return false
        }
    }
    return t.is_final()
}

// New returns a Transformer that verifies that input adheres to the Bidi Rule.
export function new() -> &Transformer {
    return &Transformer {}
}

// Transformer implements transform.Transform.
export struct Transformer {
    state: RuleState,
    has_rtl: boolean,
    seen: uint16,
}

// A rule can only be violated for "Bidi Domain names", meaning if one of the
// following categories has been observed.
function (t: &Transformer).is_rtl() -> boolean {
    const IS_RTL = (1 << bidi::R) | (1 << bidi::AL) | (1 << bidi::AN)
    return (t.seen & IS_RTL) != 0
}

// Reset implements transform.Transformer.
export function (t: &Transformer).reset() {
    *t = Transformer {}
}

// Transform implements transform.Transformer. This Transformer has state and
// needs to be reset between uses.
export function (t: &Transformer).transform(dst: [byte], mutable src: [byte], mutable at_eof: boolean) -> (integer, integer, Error) {
    let mutable err: Error = nil
    _ = err
    if dst.length() < src.length() {
        src = src[..<dst.length()]
        at_eof = false
        err = transform::err_short_dst
    }
    let (n, err1) = t.span(src, at_eof)
    dst.copy_from(src[..<n])
    if (err == nil) or ((err1 != nil) and (err1 != transform::err_short_src)) {
        err = err1
    }
    return (n, n, err)
}

// Span returns the first n bytes of src that conform to the Bidi rule.
export function (t: &Transformer).span(src: [byte], at_eof: boolean) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    if (t.state == RULE_INVALID) and t.is_rtl() {
        return (0, err_invalid)
    }
    let (_tmp, ok) = t.advance(src)
    n = _tmp
    when {
        not ok => {
            err = err_invalid
        }
        (n < src.length()) => {
            if not at_eof {
                err = transform::err_short_src
                break
            }
            err = err_invalid
        }
        not t.is_final() => {
            err = err_invalid
        }
    }
    return (n, err)
}

// Precomputing the ASCII values decreases running time for the ASCII fast path
// by about 30%.
let mutable ascii_table: [bidi::Properties; 128]

let mutable ascii_table_once: sync::Once

function init_ascii_table() {
    for i in 0..<ascii_table.length() {
        let (p, _) = bidi::lookup_rune((i as character))
        ascii_table[i] = p
    }
}

function (mutable t: &Transformer).advance(s: [byte]) -> (integer, boolean) {
    let mutable n: integer = 0
    _ = n
    ascii_table_once.do(init_ascii_table)
    let mutable e: bidi::Properties = bidi::Properties {}
    let mutable sz: integer = 0
    while n < s.length() {
        if s[n] < utf8::RUNE_SELF {
            (e, sz) = (ascii_table[s[n]], 1)
        } else {
            (e, sz) = bidi::lookup(s[n..])
            if sz <= 1 {
                if sz == 1 {
                    return (n, false)
                }
                return (n, true)
            }
        }
        let c = ((1 << e.class()) as uint16)
        t.seen |= c
        if (t.seen & EXCLUSIVE_RTL) == EXCLUSIVE_RTL {
            t.state = RULE_INVALID
            return (n, false)
        }
        {
            let tr = transitions[t.state]
            when {
                ((tr[0].mask & c) != 0) => {
                    t.state = tr[0].next
                }
                ((tr[1].mask & c) != 0) => {
                    t.state = tr[1].next
                }
                _ => {
                    t.state = RULE_INVALID
                    if t.is_rtl() {
                        return (n, false)
                    }
                }
            }
        }
        n += sz
    }
    return (n, true)
}

function (mutable t: &Transformer).advance_string(s: string) -> (integer, boolean) {
    let mutable n: integer = 0
    _ = n
    ascii_table_once.do(init_ascii_table)
    let mutable e: bidi::Properties = bidi::Properties {}
    let mutable sz: integer = 0
    while n < s.length() {
        if s[n] < utf8::RUNE_SELF {
            (e, sz) = (ascii_table[s[n]], 1)
        } else {
            (e, sz) = bidi::lookup_string(s[n..])
            if sz <= 1 {
                if sz == 1 {
                    return (n, false)
                }
                return (n, true)
            }
        }
        let c = ((1 << e.class()) as uint16)
        t.seen |= c
        if (t.seen & EXCLUSIVE_RTL) == EXCLUSIVE_RTL {
            t.state = RULE_INVALID
            return (n, false)
        }
        {
            let tr = transitions[t.state]
            when {
                ((tr[0].mask & c) != 0) => {
                    t.state = tr[0].next
                }
                ((tr[1].mask & c) != 0) => {
                    t.state = tr[1].next
                }
                _ => {
                    t.state = RULE_INVALID
                    if t.is_rtl() {
                        return (n, false)
                    }
                }
            }
        }
        n += sz
    }
    return (n, true)
}

function (t: &Transformer).is_final() -> boolean {
    return (t.state == RULE_LTR_FINAL) or (t.state == RULE_RTL_FINAL) or (t.state == RULE_INITIAL)
}
