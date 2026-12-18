// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module term

import bytes
import fmt
import io
import runtime
import strconv
import sync
import unicode.utf8

// EscapeCodes contains escape sequences that can be written to the terminal in
// order to achieve different styles of text.
export struct EscapeCodes {
    export black: [byte] `json:"Black" xml:"Black,xdefault"`,
    export red: [byte] `json:"Red" xml:"Red,xdefault"`,
    export green: [byte] `json:"Green" xml:"Green,xdefault"`,
    export yellow: [byte] `json:"Yellow" xml:"Yellow,xdefault"`,
    export blue: [byte] `json:"Blue" xml:"Blue,xdefault"`,
    export magenta: [byte] `json:"Magenta" xml:"Magenta,xdefault"`,
    export cyan: [byte] `json:"Cyan" xml:"Cyan,xdefault"`,
    export white: [byte] `json:"White" xml:"White,xdefault"`,
    export reset: [byte] `json:"Reset" xml:"Reset,xdefault"`,
}

let mutable vt100_escape_codes = EscapeCodes { black: ([byte]) { KEY_ESCAPE, '[', '3', '0', 'm' }, red: ([byte]) { KEY_ESCAPE, '[', '3', '1', 'm' }, green: ([byte]) { KEY_ESCAPE, '[', '3', '2', 'm' }, yellow: ([byte]) { KEY_ESCAPE, '[', '3', '3', 'm' }, blue: ([byte]) { KEY_ESCAPE, '[', '3', '4', 'm' }, magenta: ([byte]) { KEY_ESCAPE, '[', '3', '5', 'm' }, cyan: ([byte]) { KEY_ESCAPE, '[', '3', '6', 'm' }, white: ([byte]) { KEY_ESCAPE, '[', '3', '7', 'm' }, reset: ([byte]) { KEY_ESCAPE, '[', '0', 'm' } }

// A History provides a (possibly bounded) queue of input lines read by [Terminal.ReadLine].
export interface History {
    function add(entry: string)
    function len() -> integer
    function at(idx: integer) -> string
}

// Terminal contains the state for running a VT100 terminal that is capable of
// reading lines of input.
export struct Terminal {
    export auto_complete_callback: (line: string, pos: integer, key: character) -> (string, integer, boolean) `json:"AutoCompleteCallback" xml:"AutoCompleteCallback,xdefault"`,
    export escape: &EscapeCodes `json:"Escape" xml:"Escape,xdefault"`,
    lock: sync::Mutex,
    c: io::ReadWriter,
    prompt: [character],
    line: [character],
    pos: integer,
    echo: boolean,
    paste_active: boolean,
    cursor_x: integer,
    cursor_y: integer,
    max_line: integer,
    term_width: integer,
    term_height: integer,
    out_buf: [byte],
    remainder: [byte],
    in_buf: [byte; 256],
    read_err: Error,
    export history: History `json:"History" xml:"History,xdefault"`,
    history_index: integer,
    history_pending: string,
}

// NewTerminal runs a VT100 terminal on the given ReadWriter. If the ReadWriter is
// a local terminal, that terminal must first have been put into raw mode.
// prompt is a string that is written at the start of each input line (i.e.
// "> ").
export function new_terminal(c: io::ReadWriter, prompt: string) -> &Terminal {
    return &Terminal { escape: &vt100_escape_codes, c: c, prompt: (prompt as [character]), term_width: 80, term_height: 24, echo: true, history_index: -1, history: &StRingBuffer {} }
}

const KEY_CTRL_C = 3
const KEY_CTRL_D = 4
const KEY_CTRL_U = 21
const KEY_ENTER = '\r'
const KEY_LF = '\n'
const KEY_ESCAPE = 27
const KEY_BACKSPACE = 127
const KEY_UNKNOWN = 0xd800 + 7
const KEY_UP = 0xd800 + 8
const KEY_DOWN = 0xd800 + 9
const KEY_LEFT = 0xd800 + 10
const KEY_RIGHT = 0xd800 + 11
const KEY_ALT_LEFT = 0xd800 + 12
const KEY_ALT_RIGHT = 0xd800 + 13
const KEY_HOME = 0xd800 + 14
const KEY_END = 0xd800 + 15
const KEY_DELETE_WORD = 0xd800 + 16
const KEY_DELETE_LINE = 0xd800 + 17
const KEY_DELETE = 0xd800 + 18
const KEY_CLEAR_SCREEN = 0xd800 + 19
const KEY_TRANSPOSE = 0xd800 + 20
const KEY_PASTE_START = 0xd800 + 21
const KEY_PASTE_END = 0xd800 + 22

let crlf = ([byte]) { '\r', '\n' }
let paste_start = ([byte]) { KEY_ESCAPE, '[', '2', '0', '0', '~' }
let paste_end = ([byte]) { KEY_ESCAPE, '[', '2', '0', '1', '~' }

// bytesToKey tries to parse a key sequence from b. If successful, it returns
// the key and the remainder of the input. Otherwise it returns utf8.RuneError.
function bytes_to_key(b: [byte], paste_active: boolean) -> (character, [byte]) {
    if b.length() == 0 {
        return (utf8::RUNE_ERROR, nil)
    }
    if not paste_active {
        when b[0] is {
            1 => {
                return (KEY_HOME, b[1..])
            }
            2 => {
                return (KEY_LEFT, b[1..])
            }
            5 => {
                return (KEY_END, b[1..])
            }
            6 => {
                return (KEY_RIGHT, b[1..])
            }
            8 => {
                return (KEY_BACKSPACE, b[1..])
            }
            11 => {
                return (KEY_DELETE_LINE, b[1..])
            }
            12 => {
                return (KEY_CLEAR_SCREEN, b[1..])
            }
            20 => {
                return (KEY_TRANSPOSE, b[1..])
            }
            23 => {
                return (KEY_DELETE_WORD, b[1..])
            }
            14 => {
                return (KEY_DOWN, b[1..])
            }
            16 => {
                return (KEY_UP, b[1..])
            }
        }
    }
    if b[0] != KEY_ESCAPE {
        if not utf8::full_rune(b) {
            return (utf8::RUNE_ERROR, b)
        }
        let (r, l) = utf8::decode_rune(b)
        return (r, b[l..])
    }
    if not paste_active and (b.length() >= 3) and (b[0] == KEY_ESCAPE) and (b[1] == '[') {
        when b[2] is {
            'A' => {
                return (KEY_UP, b[3..])
            }
            'B' => {
                return (KEY_DOWN, b[3..])
            }
            'C' => {
                return (KEY_RIGHT, b[3..])
            }
            'D' => {
                return (KEY_LEFT, b[3..])
            }
            'H' => {
                return (KEY_HOME, b[3..])
            }
            'F' => {
                return (KEY_END, b[3..])
            }
        }
    }
    if not paste_active and (b.length() >= 4) and (b[0] == KEY_ESCAPE) and (b[1] == '[') and (b[2] == '3') and (b[3] == '~') {
        return (KEY_DELETE, b[4..])
    }
    if not paste_active and (b.length() >= 6) and (b[0] == KEY_ESCAPE) and (b[1] == '[') and (b[2] == '1') and (b[3] == ';') and (b[4] == '3') {
        when b[5] is {
            'C' => {
                return (KEY_ALT_RIGHT, b[6..])
            }
            'D' => {
                return (KEY_ALT_LEFT, b[6..])
            }
        }
    }
    if not paste_active and (b.length() >= 6) and bytes::equal(b[..<6], paste_start) {
        return (KEY_PASTE_START, b[6..])
    }
    if paste_active and (b.length() >= 6) and bytes::equal(b[..<6], paste_end) {
        return (KEY_PASTE_END, b[6..])
    }
    for (i, c) in b[0..] {
        if ((c >= 'a') and (c <= 'z')) or ((c >= 'A') and (c <= 'Z')) or (c == '~') {
            return (KEY_UNKNOWN, b[i + 1..])
        }
    }
    return (utf8::RUNE_ERROR, b)
}

// queue appends data to the end of t.outBuf
function (mutable t: &Terminal).queue(data: [character]) {
    t.out_buf = t.out_buf.extend(((data as string) as [byte]))
}

let space = ([character]) { ' ' }

function is_printable(key: character) -> boolean {
    let is_in_surrogate_area = (key >= 0xd800) and (key <= 0xdbff)
    return (key >= 32) and not is_in_surrogate_area
}

// moveCursorToPos appends data to t.outBuf which will move the cursor to the
// given, logical position in the text.
function (mutable t: &Terminal).move_cursor_to_pos(pos: integer) {
    if not t.echo {
        return
    }
    let mutable x = visual_length(t.prompt) + pos
    let y = x / t.term_width
    x = x % t.term_width
    let mutable up = 0
    if y < t.cursor_y {
        up = t.cursor_y - y
    }
    let mutable down = 0
    if y > t.cursor_y {
        down = y - t.cursor_y
    }
    let mutable left = 0
    if x < t.cursor_x {
        left = t.cursor_x - x
    }
    let mutable right = 0
    if x > t.cursor_x {
        right = x - t.cursor_x
    }
    t.cursor_x = x
    t.cursor_y = y
    t.move(up, down, left, right)
}

function (t: &Terminal).move(up: integer, down: integer, left: integer, right: integer) {
    let mutable m = ([character])::with_length(0)
    if up == 1 {
        m = m.appending_all([KEY_ESCAPE, '[', 'A'])
    } else if up > 1 {
        m = m.appending_all([KEY_ESCAPE, '['])
        m = m.extend((strconv::itoa(up) as [character]))
        m = m.appending('A')
    }
    if down == 1 {
        m = m.appending_all([KEY_ESCAPE, '[', 'B'])
    } else if down > 1 {
        m = m.appending_all([KEY_ESCAPE, '['])
        m = m.extend((strconv::itoa(down) as [character]))
        m = m.appending('B')
    }
    if right == 1 {
        m = m.appending_all([KEY_ESCAPE, '[', 'C'])
    } else if right > 1 {
        m = m.appending_all([KEY_ESCAPE, '['])
        m = m.extend((strconv::itoa(right) as [character]))
        m = m.appending('C')
    }
    if left == 1 {
        m = m.appending_all([KEY_ESCAPE, '[', 'D'])
    } else if left > 1 {
        m = m.appending_all([KEY_ESCAPE, '['])
        m = m.extend((strconv::itoa(left) as [character]))
        m = m.appending('D')
    }
    t.queue(m)
}

function (t: &Terminal).clear_line_to_right() {
    let op = ([character]) { KEY_ESCAPE, '[', 'K' }
    t.queue(op)
}

const MAX_LINE_LENGTH = 4096

function (mutable t: &Terminal).set_line(new_line: [character], new_pos: integer) {
    if t.echo {
        t.move_cursor_to_pos(0)
        t.write_line(new_line)
        {
            let mutable i = new_line.length()
            while i < t.line.length() {
                t.write_line(space)
                i += 1
            }
        }
        t.move_cursor_to_pos(new_pos)
    }
    t.line = new_line
    t.pos = new_pos
}

function (mutable t: &Terminal).advance_cursor(places: integer) {
    t.cursor_x += places
    t.cursor_y += t.cursor_x / t.term_width
    if t.cursor_y > t.max_line {
        t.max_line = t.cursor_y
    }
    t.cursor_x = t.cursor_x % t.term_width
    if (places > 0) and (t.cursor_x == 0) {
        t.out_buf = t.out_buf.appending_all(['\r', '\n'])
    }
}

function (mutable t: &Terminal).erase_n_previous_chars(mutable n: integer) {
    if n == 0 {
        return
    }
    if t.pos < n {
        n = t.pos
    }
    t.pos -= n
    t.move_cursor_to_pos(t.pos)
    t.line[t.pos..].copy_from(t.line[n + t.pos..])
    t.line = t.line[..<t.line.length() - n]
    if t.echo {
        t.write_line(t.line[t.pos..])
        {
            let mutable i = 0
            while i < n {
                t.queue(space)
                i += 1
            }
        }
        t.advance_cursor(n)
        t.move_cursor_to_pos(t.pos)
    }
}

// countToLeftWord returns the number of characters from the cursor to the
// start of the previous word.
function (t: &Terminal).count_to_left_word() -> integer {
    if t.pos == 0 {
        return 0
    }
    let mutable pos = t.pos - 1
    while pos > 0 {
        if t.line[pos] != ' ' {
            break
        }
        pos -= 1
    }
    while pos > 0 {
        if t.line[pos] == ' ' {
            pos += 1
            break
        }
        pos -= 1
    }
    return t.pos - pos
}

// countToRightWord returns the number of characters from the cursor to the
// start of the next word.
function (t: &Terminal).count_to_right_word() -> integer {
    let mutable pos = t.pos
    while pos < t.line.length() {
        if t.line[pos] == ' ' {
            break
        }
        pos += 1
    }
    while pos < t.line.length() {
        if t.line[pos] != ' ' {
            break
        }
        pos += 1
    }
    return pos - t.pos
}

// visualLength returns the number of visible glyphs in s.
function visual_length(runes: [character]) -> integer {
    let mutable in_escape_seq = false
    let mutable length = 0
    for r in runes {
        when {
            in_escape_seq => {
                if ((r >= 'a') and (r <= 'z')) or ((r >= 'A') and (r <= 'Z')) {
                    in_escape_seq = false
                }
            }
            (r == '\x1b') => {
                in_escape_seq = true
            }
            _ => {
                length += 1
            }
        }
    }
    return length
}

// historyAt unlocks the terminal and relocks it while calling History.At.
function (t: &Terminal).history_at(idx: integer) -> (string, boolean) {
    t.lock.unlock()
    defer t.lock.lock()
    if (idx < 0) or (idx >= t.history.len()) {
        return ("", false)
    }
    return (t.history.at(idx), true)
}

// historyAdd unlocks the terminal and relocks it while calling History.Add.
function (t: &Terminal).history_add(entry: string) {
    t.lock.unlock()
    defer t.lock.lock()
    t.history.add(entry)
}

// handleKey processes the given key and, optionally, returns a line of text
// that the user has entered.
function (mutable t: &Terminal).handle_key(key: character) -> (string, boolean) {
    let mutable line: string = ""
    _ = line
    let mutable ok: boolean = false
    _ = ok
    if t.paste_active and (key != KEY_ENTER) and (key != KEY_LF) {
        t.add_key_to_line(key)
        return (line, ok)
    }
    when key is {
        KEY_BACKSPACE => {
            if t.pos == 0 {
                return (line, ok)
            }
            t.erase_n_previous_chars(1)
        }
        KEY_ALT_LEFT => {
            t.pos -= t.count_to_left_word()
            t.move_cursor_to_pos(t.pos)
        }
        KEY_ALT_RIGHT => {
            t.pos += t.count_to_right_word()
            t.move_cursor_to_pos(t.pos)
        }
        KEY_LEFT => {
            if t.pos == 0 {
                return (line, ok)
            }
            t.pos -= 1
            t.move_cursor_to_pos(t.pos)
        }
        KEY_RIGHT => {
            if t.pos == t.line.length() {
                return (line, ok)
            }
            t.pos += 1
            t.move_cursor_to_pos(t.pos)
        }
        KEY_HOME => {
            if t.pos == 0 {
                return (line, ok)
            }
            t.pos = 0
            t.move_cursor_to_pos(t.pos)
        }
        KEY_END => {
            if t.pos == t.line.length() {
                return (line, ok)
            }
            t.pos = t.line.length()
            t.move_cursor_to_pos(t.pos)
        }
        KEY_UP => {
            let (entry, mutable ok_1) = t.history_at(t.history_index + 1)
            if not ok_1 {
                return ("", false)
            }
            if t.history_index == -1 {
                t.history_pending = (t.line as string)
            }
            t.history_index += 1
            let runes = (entry as [character])
            t.set_line(runes, runes.length())
        }
        KEY_DOWN => {
            when t.history_index is {
                -1 => {
                    return (line, ok)
                }
                0 => {
                    let runes_1 = (t.history_pending as [character])
                    t.set_line(runes_1, runes_1.length())
                    t.history_index -= 1
                }
                _ => {
                    let (entry_1, mutable ok_2) = t.history_at(t.history_index - 1)
                    if ok_2 {
                        t.history_index -= 1
                        let runes_2 = (entry_1 as [character])
                        t.set_line(runes_2, runes_2.length())
                    }
                }
            }
        }
        KEY_ENTER | KEY_LF => {
            t.move_cursor_to_pos(t.line.length())
            t.queue(("\r\n" as [character]))
            line = (t.line as string)
            ok = true
            t.line = t.line[..<0]
            t.pos = 0
            t.cursor_x = 0
            t.cursor_y = 0
            t.max_line = 0
        }
        KEY_DELETE_WORD => {
            t.erase_n_previous_chars(t.count_to_left_word())
        }
        KEY_DELETE_LINE => {
            {
                let mutable i = t.pos
                while i < t.line.length() {
                    t.queue(space)
                    t.advance_cursor(1)
                    i += 1
                }
            }
            t.line = t.line[..<t.pos]
            t.move_cursor_to_pos(t.pos)
        }
        KEY_CTRL_D | KEY_DELETE => {
            if t.pos < t.line.length() {
                t.pos += 1
                t.erase_n_previous_chars(1)
            }
        }
        KEY_CTRL_U => {
            t.erase_n_previous_chars(t.pos)
        }
        KEY_TRANSPOSE => {
            if (t.line.length() < 2) or (t.pos < 1) {
                return (line, ok)
            }
            let mutable swap = t.pos
            if swap == t.line.length() {
                swap -= 1
            }
            (t.line[swap - 1], t.line[swap]) = (t.line[swap], t.line[swap - 1])
            if t.pos < t.line.length() {
                t.pos += 1
            }
            if t.echo {
                t.move_cursor_to_pos(swap - 1)
                t.write_line(t.line[swap - 1..])
                t.move_cursor_to_pos(t.pos)
            }
        }
        KEY_CLEAR_SCREEN => {
            t.queue(("\x1b[2J\x1b[H" as [character]))
            t.queue(t.prompt)
            (t.cursor_x, t.cursor_y) = (0, 0)
            t.advance_cursor(visual_length(t.prompt))
            t.set_line(t.line, t.pos)
        }
        _ => {
            if t.auto_complete_callback != nil {
                let prefix = (t.line[..<t.pos] as string)
                let suffix = (t.line[t.pos..] as string)
                t.lock.unlock()
                let (new_line, new_pos, complete_ok) = t.auto_complete_callback(prefix + suffix, prefix.length(), key)
                t.lock.lock()
                if complete_ok {
                    t.set_line((new_line as [character]), utf8::rune_count((new_line as [byte])[..<new_pos]))
                    return (line, ok)
                }
            }
            if not is_printable(key) {
                return (line, ok)
            }
            if t.line.length() == MAX_LINE_LENGTH {
                return (line, ok)
            }
            t.add_key_to_line(key)
        }
    }
    return (line, ok)
}

// addKeyToLine inserts the given key at the current position in the current
// line.
function (mutable t: &Terminal).add_key_to_line(key: character) {
    if t.line.length() == t.line.capacity() {
        let new_line = ([character])::with_length_and_capacity(t.line.length(), 2 * (1 + t.line.length()))
        new_line.copy_from(t.line)
        t.line = new_line
    }
    t.line = t.line[..<t.line.length() + 1]
    t.line[t.pos + 1..].copy_from(t.line[t.pos..])
    t.line[t.pos] = key
    if t.echo {
        t.write_line(t.line[t.pos..])
    }
    t.pos += 1
    t.move_cursor_to_pos(t.pos)
}

function (t: &Terminal).write_line(mutable line: [character]) {
    while line.length() != 0 {
        let remaining_on_line = t.term_width - t.cursor_x
        let mutable todo = line.length()
        if todo > remaining_on_line {
            todo = remaining_on_line
        }
        t.queue(line[..<todo])
        t.advance_cursor(visual_length(line[..<todo]))
        line = line[todo..]
    }
}

// writeWithCRLF writes buf to w but replaces all occurrences of \n with \r\n.
function write_with_crlf(w: io::Writer, mutable buf: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    let mutable err: Error = nil
    _ = err
    while buf.length() > 0 {
        let i = bytes::index_byte(buf, '\n')
        let mutable todo = buf.length()
        if i >= 0 {
            todo = i
        }
        let mutable nn: integer = 0
        (nn, err) = w.write(buf[..<todo])
        n += nn
        if err != nil {
            return (n, err)
        }
        buf = buf[todo..]
        if i >= 0 {
            {
                (_, err) = w.write(crlf)
                if err != nil {
                    return (n, err)
                }
            }
            n += 1
            buf = buf[1..]
        }
    }
    return (n, nil)
}

export function (mutable t: &Terminal).write(buf: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    let mutable err: Error = nil
    function() {
        t.lock.lock()
        defer t.lock.unlock()
        if (t.cursor_x == 0) and (t.cursor_y == 0) {
            (n, err) = write_with_crlf(t.c, buf)
            return
        }
        t.move(0, 0, t.cursor_x, 0)
        t.cursor_x = 0
        t.clear_line_to_right()
        while t.cursor_y > 0 {
            t.move(1, 0, 0, 0)
            t.cursor_y -= 1
            t.clear_line_to_right()
        }
        {
            (_, err) = t.c.write(t.out_buf)
            if err != nil {
                return
            }
        }
        t.out_buf = t.out_buf[..<0]
        {
            (n, err) = write_with_crlf(t.c, buf)
            if err != nil {
                return
            }
        }
        t.write_line(t.prompt)
        if t.echo {
            t.write_line(t.line)
        }
        t.move_cursor_to_pos(t.pos)
        {
            (_, err) = t.c.write(t.out_buf)
            if err != nil {
                return
            }
        }
        t.out_buf = t.out_buf[..<0]
        return
    }()
    return (n, err)
}

// ReadPassword temporarily changes the prompt and reads a password, without
// echo, from the terminal.
//
// The AutoCompleteCallback is disabled during this call.
export function (mutable t: &Terminal).read_password(prompt: string) -> (string, Error) {
    let mutable line: string = ""
    let mutable err: Error = nil
    function() {
        t.lock.lock()
        defer t.lock.unlock()
        let old_prompt = t.prompt
        t.prompt = (prompt as [character])
        t.echo = false
        let old_auto_complete_callback = t.auto_complete_callback
        t.auto_complete_callback = nil
        defer function() {
            t.auto_complete_callback = old_auto_complete_callback
        }()
        (line, err) = t.read_line_1()
        t.prompt = old_prompt
        t.echo = true
        return
    }()
    return (line, err)
}

// ReadLine returns a line of input from the terminal, excluding the
// trailing newline. It may return partial data along with an error.
// An [io.EOF] error indicates the end of the stream. For other errors,
// such as [ErrPasteIndicator] in bracketed paste mode, a subsequent
// call may return more data.
export function (t: &Terminal).read_line() -> (string, Error) {
    t.lock.lock()
    defer t.lock.unlock()
    return t.read_line_1()
}

function (mutable t: &Terminal).read_line_1() -> (string, Error) {
    let mutable line: string = ""
    _ = line
    let mutable err: Error = nil
    _ = err
    if (t.cursor_x == 0) and (t.cursor_y == 0) {
        t.write_line(t.prompt)
        t.c.write(t.out_buf)
        t.out_buf = t.out_buf[..<0]
    }
    let mutable line_is_pasted = t.paste_active
    loop {
        let mutable rest = t.remainder
        let mutable line_ok = false
        while not line_ok {
            let mutable key: character = 0
            (key, rest) = bytes_to_key(rest, t.paste_active)
            if key == utf8::RUNE_ERROR {
                break
            }
            if not t.paste_active {
                if key == KEY_CTRL_D {
                    if t.line.length() == 0 {
                        return ("", io::eof)
                    }
                }
                if key == KEY_CTRL_C {
                    return ("", io::eof)
                }
                if key == KEY_PASTE_START {
                    t.paste_active = true
                    if t.line.length() == 0 {
                        line_is_pasted = true
                    }
                    continue
                }
            } else if key == KEY_PASTE_END {
                t.paste_active = false
                continue
            }
            if not t.paste_active {
                line_is_pasted = false
            }
            if (key == KEY_ENTER) and (rest.length() > 0) and (rest[0] == KEY_LF) {
                rest = rest[1..]
            }
            (line, line_ok) = t.handle_key(key)
        }
        if rest.length() > 0 {
            let n = t.in_buf[..].copy_from(rest)
            t.remainder = t.in_buf[..<n]
        } else {
            t.remainder = nil
        }
        t.c.write(t.out_buf)
        t.out_buf = t.out_buf[..<0]
        if line_ok {
            if t.echo {
                t.history_index = -1
                t.history_add(line)
            }
            if line_is_pasted {
                err = err_paste_indicator
            }
            return (line, err)
        }
        if t.read_err != nil {
            err = t.read_err
            t.read_err = nil
            return (line, err)
        }
        let read_buf = t.in_buf[t.remainder.length()..]
        t.lock.unlock()
        let (n_1, read_err) = t.c.read(read_buf)
        t.lock.lock()
        t.remainder = t.in_buf[..<n_1 + t.remainder.length()]
        if read_err != nil {
            t.read_err = read_err
        }
    }
}

// SetPrompt sets the prompt to be used when reading subsequent lines.
export function (mutable t: &Terminal).set_prompt(prompt: string) {
    t.lock.lock()
    defer t.lock.unlock()
    t.prompt = (prompt as [character])
}

function (mutable t: &Terminal).clear_and_repaint_line_plus_n_previous(num_prev_lines: integer) {
    t.move(t.cursor_y, 0, t.cursor_x, 0)
    (t.cursor_x, t.cursor_y) = (0, 0)
    t.clear_line_to_right()
    while t.cursor_y < num_prev_lines {
        t.move(0, 1, 0, 0)
        t.cursor_y += 1
        t.clear_line_to_right()
    }
    t.move(t.cursor_y, 0, 0, 0)
    (t.cursor_x, t.cursor_y) = (0, 0)
    t.queue(t.prompt)
    t.advance_cursor(visual_length(t.prompt))
    t.write_line(t.line)
    t.move_cursor_to_pos(t.pos)
}

export function (mutable t: &Terminal).set_size(mutable width: integer, height: integer) -> Error {
    t.lock.lock()
    defer t.lock.unlock()
    if width == 0 {
        width = 1
    }
    let old_width = t.term_width
    (t.term_width, t.term_height) = (width, height)
    when {
        (width == old_width) => {
            return nil
        }
        ((t.line.length() == 0) and (t.cursor_x == 0) and (t.cursor_y == 0)) => {
            return nil
        }
        (width < old_width) => {
            if t.cursor_x >= t.term_width {
                t.cursor_x = t.term_width - 1
            }
            t.cursor_y *= 2
            t.clear_and_repaint_line_plus_n_previous(t.max_line * 2)
        }
        (width > old_width) => {
            t.clear_and_repaint_line_plus_n_previous(t.max_line)
        }
    }
    let (_, err) = t.c.write(t.out_buf)
    t.out_buf = t.out_buf[..<0]
    return err
}

struct PasteIndicatorError {
}

export function (self_recv: PasteIndicatorError).error() -> string {
    return "terminal: ErrPasteIndicator not correctly handled"
}

// ErrPasteIndicator may be returned from ReadLine as the error, in addition
// to valid line data. It indicates that bracketed paste mode is enabled and
// that the returned line consists only of pasted data. Programs may wish to
// interpret pasted data more literally than typed data.
export let err_paste_indicator = PasteIndicatorError {}

// SetBracketedPasteMode requests that the terminal bracket paste operations
// with markers. Not all terminals support this but, if it is supported, then
// enabling this mode will stop any autocomplete callback from running due to
// pastes. Additionally, any lines that are completely pasted will be returned
// from ReadLine with the error set to ErrPasteIndicator.
export function (t: &Terminal).set_bracketed_paste_mode(on: boolean) {
    if on {
        io::write_string(t.c, "\x1b[?2004h")
    } else {
        io::write_string(t.c, "\x1b[?2004l")
    }
}

// stRingBuffer is a ring buffer of strings.
struct StRingBuffer {
    entries: [string],
    max: integer,
    head: integer,
    size: integer,
}

export function (mutable s: &StRingBuffer).add(a: string) {
    if s.entries == nil {
        const DEFAULT_NUM_ENTRIES = 100
        s.entries = ([string])::with_length(DEFAULT_NUM_ENTRIES)
        s.max = DEFAULT_NUM_ENTRIES
    }
    s.head = (s.head + 1) % s.max
    s.entries[s.head] = a
    if s.size < s.max {
        s.size += 1
    }
}

export function (s: &StRingBuffer).len() -> integer {
    return s.size
}

// At returns the value passed to the nth previous call to Add.
// If n is zero then the immediately prior value is returned, if one, then the
// next most recent, and so on. If such an element doesn't exist then ok is
// false.
export function (s: &StRingBuffer).at(n: integer) -> string {
    if (n < 0) or (n >= s.size) {
        panic(fmt::sprintf("term: history index [%d] out of range [0,%d)", n, s.size))
    }
    let mutable index = s.head - n
    if index < 0 {
        index += s.max
    }
    return s.entries[index]
}

// readPasswordLine reads from reader until it finds \n or io.EOF.
// The slice returned does not include the \n.
// readPasswordLine also ignores any \r it finds.
// Windows uses \r as end of line. So, on Windows, readPasswordLine
// reads until it finds \r and ignores any \n it finds during processing.
function read_password_line(reader: io::Reader) -> ([byte], Error) {
    let buf: [byte; 1] = ([byte; 1])::zero()
    let mutable ret: [byte] = nil
    loop {
        let (n, err) = reader.read(buf[..])
        if n > 0 {
            when buf[0] is {
                '\b' => {
                    if ret.length() > 0 {
                        ret = ret[..<ret.length() - 1]
                    }
                }
                '\n' => {
                    if runtime::GOOS != "windows" {
                        return (ret, nil)
                    }
                }
                '\r' => {
                    if runtime::GOOS == "windows" {
                        return (ret, nil)
                    }
                }
                _ => {
                    ret = ret.appending(buf[0])
                }
            }
            continue
        }
        if err != nil {
            if (err == io::eof) and (ret.length() > 0) {
                return (ret, nil)
            }
            return (ret, err)
        }
    }
}
