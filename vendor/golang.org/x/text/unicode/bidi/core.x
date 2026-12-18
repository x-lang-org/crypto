// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module bidi

import fmt

// level is the embedding level of a character. Even embedding levels indicate
// left-to-right order and odd levels indicate right-to-left order. The special
// level of -1 is reserved for undefined order.
type Level = int8

const IMPLICIT_LEVEL: Level = -1

// in returns if x is equal to any of the values in set.
function (c: Class).in(set: [Class]...) -> boolean {
    for s in set {
        if c == s {
            return true
        }
    }
    return false
}

// A paragraph contains the state of a paragraph.
struct Paragraph_1 {
    initial_types: [Class],
    pair_types: [BracketType],
    pair_values: [character],
    embedding_level: Level,
    result_types: [Class],
    result_levels: [Level],
    matching_pdi: [integer],
    matching_isolate_initiator: [integer],
}

// newParagraph initializes a paragraph. The user needs to supply a few arrays
// corresponding to the preprocessed text input. The types correspond to the
// Unicode BiDi classes for each rune. pairTypes indicates the bracket type for
// each rune. pairValues provides a unique bracket class identifier for each
// rune (suggested is the rune of the open bracket for opening and matching
// close brackets, after normalization). The embedding levels are optional, but
// may be supplied to encode embedding levels of styled text.
function new_paragraph(types: [Class], pair_types: [BracketType], pair_values: [character], levels: Level) -> (&Paragraph_1, Error) {
    let mutable err: Error = nil
    {
        err = validate_types(types)
        if err != nil {
            return (nil, err)
        }
    }
    {
        err = validate_pb_types(pair_types)
        if err != nil {
            return (nil, err)
        }
    }
    {
        err = validate_pb_values(pair_values, pair_types)
        if err != nil {
            return (nil, err)
        }
    }
    {
        err = validate_paragraph_embedding_level(levels)
        if err != nil {
            return (nil, err)
        }
    }
    let p = &Paragraph_1 { initial_types: (nil as [Class]).extend(types), embedding_level: levels, pair_types: pair_types, pair_values: pair_values, result_types: (nil as [Class]).extend(types) }
    p.run_1()
    return (p, nil)
}

export function (p: &Paragraph_1).len() -> integer {
    return p.initial_types.length()
}

// The algorithm. Does not include line-based processing (Rules L1, L2).
// These are applied later in the line-based phase of the algorithm.
function (mutable p: &Paragraph_1).run_1() {
    p.determine_matching_isolates()
    if p.embedding_level == IMPLICIT_LEVEL {
        p.embedding_level = p.determine_paragraph_embedding_level(0, p.len())
    }
    p.result_levels = ([Level])::with_length(p.len())
    set_levels(p.result_levels, p.embedding_level)
    p.determine_explicit_embedding_levels()
    for seq in p.determine_isolating_run_sequences() {
        seq.resolve_weak_types()
        resolve_paired_brackets(seq)
        seq.resolve_neutral_types()
        seq.resolve_implicit_levels()
        seq.apply_levels_and_types()
    }
    p.assign_levels_to_characters_removed_by_x9()
}

// determineMatchingIsolates determines the matching PDI for each isolate
// initiator and vice versa.
//
// Definition BD9.
//
// At the end of this function:
//
//   - The member variable matchingPDI is set to point to the index of the
//     matching PDI character for each isolate initiator character. If there is
//     no matching PDI, it is set to the length of the input text. For other
//     characters, it is set to -1.
//   - The member variable matchingIsolateInitiator is set to point to the
//     index of the matching isolate initiator character for each PDI character.
//     If there is no matching isolate initiator, or the character is not a PDI,
//     it is set to -1.
function (mutable p: &Paragraph_1).determine_matching_isolates() {
    p.matching_pdi = ([integer])::with_length(p.len())
    p.matching_isolate_initiator = ([integer])::with_length(p.len())
    for i in 0..<p.matching_isolate_initiator.length() {
        p.matching_isolate_initiator[i] = -1
    }
    let mutable open: [integer] = nil
    for i_1 in 0..<p.matching_pdi.length() {
        p.matching_pdi[i_1] = -1
        {
            let t = p.result_types[i_1]
            when {
                t.in(LRI, RLI, FSI) => {
                    open = open.appending(i_1)
                }
                ((t == PDI) and (open.length() > 0)) => {
                    let j = open[open.length() - 1]
                    open = open[..<open.length() - 1]
                    p.matching_pdi[j] = i_1
                    p.matching_isolate_initiator[i_1] = j
                }
            }
        }
    }
    for i_2 in open {
        p.matching_pdi[i_2] = p.len()
    }
}

// determineParagraphEmbeddingLevel reports the resolved paragraph direction of
// the substring limited by the given range [start, end).
//
// Determines the paragraph level based on rules P2, P3. This is also used
// in rule X5c to find if an FSI should resolve to LRI or RLI.
function (p: &Paragraph_1).determine_paragraph_embedding_level(start: integer, end: integer) -> Level {
    let mutable strong_type: Class = UNKNOWN_CLASS
    {
        let mutable i = start
        while i < end {
            {
                let t = p.result_types[i]
                if t.in(L, AL, R) {
                    strong_type = t
                    break
                } else if t.in(FSI, LRI, RLI) {
                    i = p.matching_pdi[i]
                    if i > end {
                        panic("assert (i <= end)")
                    }
                }
            }
            i += 1
        }
    }
    when strong_type is {
        UNKNOWN_CLASS => {
            return 0
        }
        L => {
            return 0
        }
        _ => {
            return 1
        }
    }
}

const MAX_DEPTH = 125

// This stack will store the embedding levels and override and isolated
// statuses
struct DirectionalStatusStack {
    stack_counter: integer,
    embedding_level_stack: [Level; MAX_DEPTH + 1],
    override_status_stack: [Class; MAX_DEPTH + 1],
    isolate_status_stack: [boolean; MAX_DEPTH + 1],
}

function (mutable s: &DirectionalStatusStack).empty() {
    s.stack_counter = 0
}

function (mutable s: &DirectionalStatusStack).pop() {
    s.stack_counter -= 1
}

function (s: &DirectionalStatusStack).depth() -> integer {
    return s.stack_counter
}

function (mutable s: &DirectionalStatusStack).push(level: Level, override_status: Class, isolate_status: boolean) {
    s.embedding_level_stack[s.stack_counter] = level
    s.override_status_stack[s.stack_counter] = override_status
    s.isolate_status_stack[s.stack_counter] = isolate_status
    s.stack_counter += 1
}

function (s: &DirectionalStatusStack).last_embedding_level() -> Level {
    return s.embedding_level_stack[s.stack_counter - 1]
}

function (s: &DirectionalStatusStack).last_directional_override_status() -> Class {
    return s.override_status_stack[s.stack_counter - 1]
}

function (s: &DirectionalStatusStack).last_directional_isolate_status() -> boolean {
    return s.isolate_status_stack[s.stack_counter - 1]
}

// Determine explicit levels using rules X1 - X8
function (mutable p: &Paragraph_1).determine_explicit_embedding_levels() {
    let stack: DirectionalStatusStack = DirectionalStatusStack {}
    let mutable overflow_isolate_count: integer = 0
    let mutable overflow_embedding_count: integer = 0
    let mutable valid_isolate_count: integer = 0
    stack.push(p.embedding_level, ON, false)
    for (i, t) in p.result_types {
        when t is {
            RLE | LRE | RLO | LRO | RLI | LRI | FSI => {
                let is_isolate = t.in(RLI, LRI, FSI)
                let mutable is_rtl = t.in(RLE, RLO, RLI)
                if t == FSI {
                    is_rtl = (p.determine_paragraph_embedding_level(i + 1, p.matching_pdi[i]) == 1)
                }
                if is_isolate {
                    p.result_levels[i] = stack.last_embedding_level()
                    if stack.last_directional_override_status() != ON {
                        p.result_types[i] = stack.last_directional_override_status()
                    }
                }
                let mutable new_level: Level = 0
                if is_rtl {
                    new_level = (stack.last_embedding_level() + 1) | 1
                } else {
                    new_level = (stack.last_embedding_level() + 2) & ~(1 as Level)
                }
                if (new_level <= MAX_DEPTH) and (overflow_isolate_count == 0) and (overflow_embedding_count == 0) {
                    if is_isolate {
                        valid_isolate_count += 1
                    }
                    when t is {
                        LRO => {
                            stack.push(new_level, L, is_isolate)
                        }
                        RLO => {
                            stack.push(new_level, R, is_isolate)
                        }
                        _ => {
                            stack.push(new_level, ON, is_isolate)
                        }
                    }
                    if not is_isolate {
                        p.result_levels[i] = new_level
                    }
                } else {
                    if is_isolate {
                        overflow_isolate_count += 1
                    } else {
                        if overflow_isolate_count == 0 {
                            overflow_embedding_count += 1
                        }
                    }
                }
            }
            PDI => {
                if overflow_isolate_count > 0 {
                    overflow_isolate_count -= 1
                } else if valid_isolate_count == 0 {
                } else {
                    overflow_embedding_count = 0
                    while not stack.last_directional_isolate_status() {
                        stack.pop()
                    }
                    stack.pop()
                    valid_isolate_count -= 1
                }
                p.result_levels[i] = stack.last_embedding_level()
            }
            PDF => {
                p.result_levels[i] = stack.last_embedding_level()
                if overflow_isolate_count > 0 {
                } else if overflow_embedding_count > 0 {
                    overflow_embedding_count -= 1
                } else if not stack.last_directional_isolate_status() and (stack.depth() >= 2) {
                    stack.pop()
                }
            }
            B => {
                stack.empty()
                overflow_isolate_count = 0
                overflow_embedding_count = 0
                valid_isolate_count = 0
                p.result_levels[i] = p.embedding_level
            }
            _ => {
                p.result_levels[i] = stack.last_embedding_level()
                if stack.last_directional_override_status() != ON {
                    p.result_types[i] = stack.last_directional_override_status()
                }
            }
        }
    }
}

struct IsolatingRunSequence {
    p: &Paragraph_1,
    indexes: [integer],
    types: [Class],
    resolved_levels: [Level],
    level: Level,
    sos: Class,
    eos: Class,
}

export function (i: &IsolatingRunSequence).len() -> integer {
    return i.indexes.length()
}

// Rule X10, second bullet: Determine the start-of-sequence (sos) and end-of-sequence (eos) types,
// either L or R, for each isolating run sequence.
function (p: &Paragraph_1).isolating_run_sequence(indexes: [integer]) -> &IsolatingRunSequence {
    let length = indexes.length()
    let mutable types = ([Class])::with_length(length)
    for (i, x) in indexes {
        types[i] = p.result_types[x]
    }
    let mutable prev_char = indexes[0] - 1
    while (prev_char >= 0) and is_removed_by_x9(p.initial_types[prev_char]) {
        prev_char -= 1
    }
    let mutable prev_level = p.embedding_level
    if prev_char >= 0 {
        prev_level = p.result_levels[prev_char]
    }
    let mutable succ_level: Level = 0
    let last_type = types[length - 1]
    if last_type.in(LRI, RLI, FSI) {
        succ_level = p.embedding_level
    } else {
        let mutable limit = indexes[length - 1] + 1
        while (limit < p.len()) and is_removed_by_x9(p.initial_types[limit]) {
            limit += 1
        }
        succ_level = p.embedding_level
        if limit < p.len() {
            succ_level = p.result_levels[limit]
        }
    }
    let level = p.result_levels[indexes[0]]
    return &IsolatingRunSequence { p: p, indexes: indexes, types: types, level: level, sos: type_for_level(max(prev_level, level)), eos: type_for_level(max(succ_level, level)) }
}

// Resolving weak types Rules W1-W7.
//
// Note that some weak types (EN, AN) remain after this processing is
// complete.
function (mutable s: &IsolatingRunSequence).resolve_weak_types() {
    s.assert_only(L, R, AL, EN, ES, ET, AN, CS, B, S, WS, ON, NSM, LRI, RLI, FSI, PDI)
    let mutable preceding_character_type = s.sos
    for (i, t) in s.types {
        if t == NSM {
            s.types[i] = preceding_character_type
        } else {
            preceding_character_type = t
        }
    }
    let mutable last_strong = UNKNOWN_CLASS
    for (i_1, t_1) in s.types {
        when {
            t_1.in(L, R, AL) => {
                last_strong = t_1
            }
            ((t_1 == EN) and (last_strong == AL)) => {
                s.types[i_1] = AN
            }
        }
    }
    for (i_2, t_2) in s.types {
        if t_2 == AL {
            s.types[i_2] = R
        }
    }
    {
        let mutable i_3 = 1
        while i_3 < (s.len() - 1) {
            let mutable t_3 = s.types[i_3]
            if (t_3 == ES) or (t_3 == CS) {
                let prev_sep_type = s.types[i_3 - 1]
                let succ_sep_type = s.types[i_3 + 1]
                if (prev_sep_type == EN) and (succ_sep_type == EN) {
                    s.types[i_3] = EN
                } else if (s.types[i_3] == CS) and (prev_sep_type == AN) and (succ_sep_type == AN) {
                    s.types[i_3] = AN
                }
            }
            i_3 += 1
        }
    }
    {
        let mutable i_4 = 0
        while i_4 < s.types.length() {
            if s.types[i_4] != ET {
                i_4 += 1
                continue
            }
            let run_start = i_4
            let run_end = s.find_run_limit(run_start, ET)
            let mutable t_4 = s.sos
            if run_start > 0 {
                t_4 = s.types[run_start - 1]
            }
            if t_4 != EN {
                t_4 = s.eos
                if run_end < s.types.length() {
                    t_4 = s.types[run_end]
                }
            }
            if t_4 == EN {
                set_types(s.types[run_start..<run_end], EN)
            }
            i_4 = run_end
            i_4 += 1
        }
    }
    for (i_5, t_5) in s.types {
        if t_5.in(ES, ET, CS) {
            s.types[i_5] = ON
        }
    }
    let mutable prev_strong_type = s.sos
    for (i_6, t_6) in s.types {
        when {
            ((t_6 == L) or (t_6 == R)) => {
                prev_strong_type = t_6
            }
            ((t_6 == EN) and (prev_strong_type == L)) => {
                s.types[i_6] = L
            }
        }
    }
}

// 6) resolving neutral types Rules N1-N2.
function (s: &IsolatingRunSequence).resolve_neutral_types() {
    s.assert_only(L, R, EN, AN, B, S, WS, ON, RLI, LRI, FSI, PDI)
    for (i, t) in s.types {
        when t is {
            WS | ON | B | S | RLI | LRI | FSI | PDI => {
                let run_start = i
                let run_end = s.find_run_limit(run_start, B, S, WS, ON, RLI, LRI, FSI, PDI)
                let mutable lead_type: Class = 0
                let mutable trail_type: Class = 0
                if run_start == 0 {
                    lead_type = s.sos
                } else {
                    lead_type = s.types[run_start - 1]
                    if lead_type.in(AN, EN) {
                        lead_type = R
                    }
                }
                if run_end == s.types.length() {
                    trail_type = s.eos
                } else {
                    trail_type = s.types[run_end]
                    if trail_type.in(AN, EN) {
                        trail_type = R
                    }
                }
                let mutable resolved_type: Class = 0
                if lead_type == trail_type {
                    resolved_type = lead_type
                } else {
                    resolved_type = type_for_level(s.level)
                }
                set_types(s.types[run_start..<run_end], resolved_type)
                i = run_end
            }
        }
    }
}

function set_levels(mutable levels: [Level], new_level: Level) {
    for i in 0..<levels.length() {
        levels[i] = new_level
    }
}

function set_types(mutable types: [Class], new_type: Class) {
    for i in 0..<types.length() {
        types[i] = new_type
    }
}

// 7) resolving implicit embedding levels Rules I1, I2.
function (mutable s: &IsolatingRunSequence).resolve_implicit_levels() {
    s.assert_only(L, R, EN, AN)
    s.resolved_levels = ([Level])::with_length(s.types.length())
    set_levels(s.resolved_levels, s.level)
    if (s.level & 1) == 0 {
        for (i, t) in s.types {
            if t == L {
            } else if t == R {
                s.resolved_levels[i] += 1
            } else {
                s.resolved_levels[i] += 2
            }
        }
    } else {
        for (i_1, t_1) in s.types {
            if t_1 == R {
            } else {
                s.resolved_levels[i_1] += 1
            }
        }
    }
}

// Applies the levels and types resolved in rules W1-I2 to the
// resultLevels array.
function (mutable s: &IsolatingRunSequence).apply_levels_and_types() {
    for (i, x) in s.indexes {
        s.p.result_types[x] = s.types[i]
        s.p.result_levels[x] = s.resolved_levels[i]
    }
}

// Return the limit of the run consisting only of the types in validSet
// starting at index. This checks the value at index, and will return
// index if that value is not in validSet.
function (s: &IsolatingRunSequence).find_run_limit(mutable index: integer, valid_set: [Class]...) -> integer {
    label 'loop_:
    while index < s.types.length() {
        let t = s.types[index]
        for valid in valid_set {
            if t == valid {
                index += 1
                continue 'loop_
            }
        }
        return index
        index += 1
    }
    return s.types.length()
}

// Algorithm validation. Assert that all values in types are in the
// provided set.
function (s: &IsolatingRunSequence).assert_only(codes: [Class]...) {
    label 'loop_:
    for (i, t) in s.types {
        for c in codes {
            if t == c {
                continue 'loop_
            }
        }
        panic(fmt::errorf("invalid bidi code %v present in assertOnly at position %d", t, s.indexes[i]))
    }
}

// determineLevelRuns returns an array of level runs. Each level run is
// described as an array of indexes into the input string.
//
// Determines the level runs. Rule X9 will be applied in determining the
// runs, in the way that makes sure the characters that are supposed to be
// removed are not included in the runs.
function (p: &Paragraph_1).determine_level_runs() -> [[integer]] {
    let mutable run = ([integer])::with_length(0)
    let mutable all_runs = ([[integer]])::with_length(0)
    let mutable current_level = IMPLICIT_LEVEL
    for i in 0..<p.initial_types.length() {
        if not is_removed_by_x9(p.initial_types[i]) {
            if p.result_levels[i] != current_level {
                if current_level >= 0 {
                    all_runs = all_runs.appending(run)
                    run = nil
                }
                current_level = p.result_levels[i]
            }
            run = run.appending(i)
        }
    }
    if run.length() > 0 {
        all_runs = all_runs.appending(run)
    }
    return all_runs
}

// Definition BD13. Determine isolating run sequences.
function (p: &Paragraph_1).determine_isolating_run_sequences() -> [&IsolatingRunSequence] {
    let level_runs = p.determine_level_runs()
    let mutable run_for_character = ([integer])::with_length(p.len())
    for (i, run) in level_runs {
        for index in run {
            run_for_character[index] = i
        }
    }
    let mutable sequences = ([&IsolatingRunSequence])::with_length(0)
    let mutable current_run_sequence: [integer] = nil
    for run_1 in level_runs {
        let first = run_1[0]
        if (p.initial_types[first] != PDI) or (p.matching_isolate_initiator[first] == -1) {
            current_run_sequence = nil
            loop {
                current_run_sequence = current_run_sequence.extend(run_1)
                let last = current_run_sequence[current_run_sequence.length() - 1]
                let last_t = p.initial_types[last]
                if last_t.in(LRI, RLI, FSI) and (p.matching_pdi[last] != p.len()) {
                    run_1 = level_runs[run_for_character[p.matching_pdi[last]]]
                } else {
                    break
                }
            }
            sequences = sequences.appending(p.isolating_run_sequence(current_run_sequence))
        }
    }
    return sequences
}

// Assign level information to characters removed by rule X9. This is for
// ease of relating the level information to the original input data. Note
// that the levels assigned to these codes are arbitrary, they're chosen so
// as to avoid breaking level runs.
function (mutable p: &Paragraph_1).assign_levels_to_characters_removed_by_x9() {
    for (i, t) in p.initial_types {
        if t.in(LRE, RLE, LRO, RLO, PDF, BN) {
            p.result_types[i] = t
            p.result_levels[i] = -1
        }
    }
    if p.result_levels[0] == -1 {
        p.result_levels[0] = p.embedding_level
    }
    {
        let mutable i_1 = 1
        while i_1 < p.initial_types.length() {
            if p.result_levels[i_1] == -1 {
                p.result_levels[i_1] = p.result_levels[i_1 - 1]
            }
            i_1 += 1
        }
    }
}

// getLevels computes levels array breaking lines at offsets in linebreaks.
// Rule L1.
//
// The linebreaks array must include at least one value. The values must be
// in strictly increasing order (no duplicates) between 1 and the length of
// the text, inclusive. The last value must be the length of the text.
function (p: &Paragraph_1).get_levels(linebreaks: [integer]) -> [Level] {
    validate_line_breaks(linebreaks, p.len())
    let mutable result = (nil as [Level]).extend(p.result_levels)
    for (i, t) in p.initial_types {
        if t.in(B, S) {
            result[i] = p.embedding_level
            {
                let mutable j = i - 1
                while j >= 0 {
                    if is_whitespace(p.initial_types[j]) {
                        result[j] = p.embedding_level
                    } else {
                        break
                    }
                    j -= 1
                }
            }
        }
    }
    let mutable start = 0
    for limit in linebreaks {
        {
            let mutable j_1 = limit - 1
            while j_1 >= start {
                if is_whitespace(p.initial_types[j_1]) {
                    result[j_1] = p.embedding_level
                } else {
                    break
                }
                j_1 -= 1
            }
        }
        start = limit
    }
    return result
}

// getReordering returns the reordering of lines from a visual index to a
// logical index for line breaks at the given offsets.
//
// Lines are concatenated from left to right. So for example, the fifth
// character from the left on the third line is
//
//	getReordering(linebreaks)[linebreaks[1] + 4]
//
// (linebreaks[1] is the position after the last character of the second
// line, which is also the index of the first character on the third line,
// and adding four gets the fifth character from the left).
//
// The linebreaks array must include at least one value. The values must be
// in strictly increasing order (no duplicates) between 1 and the length of
// the text, inclusive. The last value must be the length of the text.
function (p: &Paragraph_1).get_reordering(linebreaks: [integer]) -> [integer] {
    validate_line_breaks(linebreaks, p.len())
    return compute_multiline_reordering(p.get_levels(linebreaks), linebreaks)
}

// Return multiline reordering array for a given level array. Reordering
// does not occur across a line break.
function compute_multiline_reordering(levels: [Level], linebreaks: [integer]) -> [integer] {
    let mutable result = ([integer])::with_length(levels.length())
    let mutable start = 0
    for limit in linebreaks {
        let temp_levels = ([Level])::with_length(limit - start)
        temp_levels.copy_from(levels[start..])
        for (j, order) in compute_reordering(temp_levels) {
            result[start + j] = order + start
        }
        start = limit
    }
    return result
}

// Return reordering array for a given level array. This reorders a single
// line. The reordering is a visual to logical map. For example, the
// leftmost char is string.charAt(order[0]). Rule L2.
function compute_reordering(levels: [Level]) -> [integer] {
    let mutable result = ([integer])::with_length(levels.length())
    for i in 0..<result.length() {
        result[i] = i
    }
    let mutable highest_level = (0 as Level)
    let mutable lowest_odd_level = ((MAX_DEPTH + 2) as Level)
    for level in levels {
        if level > highest_level {
            highest_level = level
        }
        if ((level & 1) != 0) and (level < lowest_odd_level) {
            lowest_odd_level = level
        }
    }
    {
        let mutable level_1 = highest_level
        while level_1 >= lowest_odd_level {
            {
                let mutable i_1 = 0
                while i_1 < levels.length() {
                    if levels[i_1] >= level_1 {
                        let start = i_1
                        let mutable limit = i_1 + 1
                        while (limit < levels.length()) and (levels[limit] >= level_1) {
                            limit += 1
                        }
                        {
                            let (mutable j, mutable k) = (start, limit - 1)
                            while j < k {
                                (result[j], result[k]) = (result[k], result[j])
                                (j, k) = (j + 1, k - 1)
                            }
                        }
                        i_1 = limit
                    }
                    i_1 += 1
                }
            }
            level_1 -= 1
        }
    }
    return result
}

// isWhitespace reports whether the type is considered a whitespace type for the
// line break rules.
function is_whitespace(c: Class) -> boolean {
    when c is {
        LRE | RLE | LRO | RLO | PDF | LRI | RLI | FSI | PDI | BN | WS => {
            return true
        }
    }
    return false
}

// isRemovedByX9 reports whether the type is one of the types removed in X9.
function is_removed_by_x9(c: Class) -> boolean {
    when c is {
        LRE | RLE | LRO | RLO | PDF | BN => {
            return true
        }
    }
    return false
}

// typeForLevel reports the strong type (L or R) corresponding to the level.
function type_for_level(level: Level) -> Class {
    if (level & 0x1) == 0 {
        return L
    }
    return R
}

function validate_types(types: [Class]) -> Error {
    if types.length() == 0 {
        return fmt::errorf("types is null")
    }
    for (i, t) in types[..<types.length() - 1] {
        if t == B {
            return fmt::errorf("B type before end of paragraph at index: %d", i)
        }
    }
    return nil
}

function validate_paragraph_embedding_level(embedding_level: Level) -> Error {
    if (embedding_level != IMPLICIT_LEVEL) and (embedding_level != 0) and (embedding_level != 1) {
        return fmt::errorf("illegal paragraph embedding level: %d", embedding_level)
    }
    return nil
}

function validate_line_breaks(linebreaks: [integer], text_length: integer) -> Error {
    let mutable prev = 0
    for (i, next) in linebreaks {
        if next <= prev {
            return fmt::errorf("bad linebreak: %d at index: %d", next, i)
        }
        prev = next
    }
    if prev != text_length {
        return fmt::errorf("last linebreak was %d, want %d", prev, text_length)
    }
    return nil
}

function validate_pb_types(pair_types: [BracketType]) -> Error {
    if pair_types.length() == 0 {
        return fmt::errorf("pairTypes is null")
    }
    for (i, pt) in pair_types {
        when pt is {
            BP_NONE | BP_OPEN | BP_CLOSE => {
            }
            _ => {
                return fmt::errorf("illegal pairType value at %d: %v", i, pair_types[i])
            }
        }
    }
    return nil
}

function validate_pb_values(pair_values: [character], pair_types: [BracketType]) -> Error {
    if pair_values == nil {
        return fmt::errorf("pairValues is null")
    }
    if pair_types.length() != pair_values.length() {
        return fmt::errorf("pairTypes is different length from pairValues")
    }
    return nil
}
