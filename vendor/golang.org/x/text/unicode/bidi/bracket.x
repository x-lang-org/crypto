// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module bidi

import container.list
import fmt
import sort

// Bidi_Paired_Bracket_Type
// BD14. An opening paired bracket is a character whose
// Bidi_Paired_Bracket_Type property value is Open.
//
// BD15. A closing paired bracket is a character whose
// Bidi_Paired_Bracket_Type property value is Close.
type BracketType = byte

const BP_NONE: BracketType = 0
const BP_OPEN: BracketType = 1
const BP_CLOSE: BracketType = 2

// bracketPair holds a pair of index values for opening and closing bracket
// location of a bracket pair.
struct BracketPair {
    opener: integer,
    closer: integer,
}

export function (b: &BracketPair).string() -> string {
    return fmt::sprintf("(%v, %v)", b.opener, b.closer)
}

// bracketPairs is a slice of bracketPairs with a sort.Interface implementation.
type BracketPairs = [BracketPair]

export function (b: BracketPairs).len() -> integer {
    return b.length()
}

export function (mutable b: BracketPairs).swap(i: integer, j: integer) {
    (b[i], b[j]) = (b[j], b[i])
}

export function (b: BracketPairs).less(i: integer, j: integer) -> boolean {
    return b[i].opener < b[j].opener
}

// resolvePairedBrackets runs the paired bracket part of the UBA algorithm.
//
// For each rune, it takes the indexes into the original string, the class the
// bracket type (in pairTypes) and the bracket identifier (pairValues). It also
// takes the direction type for the start-of-sentence and the embedding level.
//
// The identifiers for bracket types are the rune of the canonicalized opening
// bracket for brackets (open or close) or 0 for runes that are not brackets.
function resolve_paired_brackets(s: &IsolatingRunSequence) {
    let p = BracketPairer { sos: s.sos, openers: list::new(), codes_isolated_run: s.types, indexes: s.indexes }
    let mutable dir_embed = L
    if (s.level & 1) != 0 {
        dir_embed = R
    }
    p.locate_brackets(s.p.pair_types, s.p.pair_values)
    p.resolve_brackets(dir_embed, s.p.initial_types)
}

struct BracketPairer {
    sos: Class,
    openers: &list::List,
    pair_positions: BracketPairs,
    codes_isolated_run: [Class],
    indexes: [integer],
}

// matchOpener reports whether characters at given positions form a matching
// bracket pair.
function (p: &BracketPairer).match_opener(pair_values: [character], opener: integer, closer: integer) -> boolean {
    return pair_values[p.indexes[opener]] == pair_values[p.indexes[closer]]
}

const MAX_PAIRING_DEPTH = 63

// locateBrackets locates matching bracket pairs according to BD16.
//
// This implementation uses a linked list instead of a stack, because, while
// elements are added at the front (like a push) they are not generally removed
// in atomic 'pop' operations, reducing the benefit of the stack archetype.
function (mutable p: &BracketPairer).locate_brackets(pair_types: [BracketType], pair_values: [character]) {
    for (i, index) in p.indexes {
        if (pair_types[index] == BP_NONE) or (p.codes_isolated_run[i] != ON) {
            continue
        }
        when pair_types[index] is {
            BP_OPEN => {
                if p.openers.len() == MAX_PAIRING_DEPTH {
                    p.openers.init()
                    return
                }
                p.openers.push_front(i)
            }
            BP_CLOSE => {
                let mutable count = 0
                {
                    let mutable elem = p.openers.front()
                    while elem != nil {
                        count += 1
                        let opener = assert_as<integer>(elem.value)
                        if p.match_opener(pair_values, opener, i) {
                            p.pair_positions = p.pair_positions.appending(BracketPair { opener: opener, closer: i })
                            while count > 0 {
                                p.openers.remove(p.openers.front())
                                count -= 1
                            }
                            break
                        }
                        elem = elem.next()
                    }
                }
                sort::sort(p.pair_positions)
            }
        }
    }
}

// getStrongTypeN0 maps character's directional code to strong type as required
// by rule N0.
//
// TODO: have separate type for "strong" directionality.
function (p: &BracketPairer).get_strong_type_n0(index: integer) -> Class {
    when p.codes_isolated_run[index] is {
        EN | AN | AL | R => {
            return R
        }
        L => {
            return L
        }
        _ => {
            return ON
        }
    }
}

// classifyPairContent reports the strong types contained inside a Bracket Pair,
// assuming the given embedding direction.
//
// It returns ON if no strong type is found. If a single strong type is found,
// it returns this type. Otherwise it returns the embedding direction.
//
// TODO: use separate type for "strong" directionality.
function (p: &BracketPairer).classify_pair_content(loc: BracketPair, dir_embed: Class) -> Class {
    let mutable dir_opposite = ON
    {
        let mutable i = loc.opener + 1
        while i < loc.closer {
            let dir = p.get_strong_type_n0(i)
            if dir == ON {
                i += 1
                continue
            }
            if dir == dir_embed {
                return dir
            }
            dir_opposite = dir
            i += 1
        }
    }
    return dir_opposite
}

// classBeforePair determines which strong types are present before a Bracket
// Pair. Return R or L if strong type found, otherwise ON.
function (p: &BracketPairer).class_before_pair(loc: BracketPair) -> Class {
    {
        let mutable i = loc.opener - 1
        while i >= 0 {
            {
                let dir = p.get_strong_type_n0(i)
                if dir != ON {
                    return dir
                }
            }
            i -= 1
        }
    }
    return p.sos
}

// assignBracketType implements rule N0 for a single bracket pair.
function (p: &BracketPairer).assign_bracket_type(loc: BracketPair, dir_embed: Class, initial_types: [Class]) {
    let mutable dir_pair = p.classify_pair_content(loc, dir_embed)
    if dir_pair == ON {
        return
    }
    if dir_pair != dir_embed {
        dir_pair = p.class_before_pair(loc)
        if (dir_pair == dir_embed) or (dir_pair == ON) {
            dir_pair = dir_embed
        }
    }
    p.set_brackets_to_type(loc, dir_pair, initial_types)
}

function (mutable p: &BracketPairer).set_brackets_to_type(loc: BracketPair, dir_pair: Class, initial_types: [Class]) {
    p.codes_isolated_run[loc.opener] = dir_pair
    p.codes_isolated_run[loc.closer] = dir_pair
    {
        let mutable i = loc.opener + 1
        while i < loc.closer {
            let index = p.indexes[i]
            if initial_types[index] != NSM {
                break
            }
            p.codes_isolated_run[i] = dir_pair
            i += 1
        }
    }
    {
        let mutable i_1 = loc.closer + 1
        while i_1 < p.indexes.length() {
            let index_1 = p.indexes[i_1]
            if initial_types[index_1] != NSM {
                break
            }
            p.codes_isolated_run[i_1] = dir_pair
            i_1 += 1
        }
    }
}

// resolveBrackets implements rule N0 for a list of pairs.
function (p: &BracketPairer).resolve_brackets(dir_embed: Class, initial_types: [Class]) {
    for loc in p.pair_positions {
        p.assign_bracket_type(loc, dir_embed, initial_types)
    }
}
