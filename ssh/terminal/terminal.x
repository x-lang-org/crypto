// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package terminal provides support functions for dealing with terminals, as
// commonly found on UNIX systems.
//
// Deprecated: this package moved to golang.org/x/term.

module terminal

import io
import "golang.org/x/term"

// EscapeCodes contains escape sequences that can be written to the terminal in
// order to achieve different styles of text.
//
//x:fix inline
export alias EscapeCodes = term::EscapeCodes

// Terminal contains the state for running a VT100 terminal that is capable of
// reading lines of input.
//
//x:fix inline
export alias Terminal = term::Terminal

// NewTerminal runs a VT100 terminal on the given ReadWriter. If the ReadWriter is
// a local terminal, that terminal must first have been put into raw mode.
// prompt is a string that is written at the start of each input line (i.e.
// "> ").
//
//x:fix inline
export function new_terminal(c: io::ReadWriter, prompt: string) -> &Terminal {
    return term::new_terminal(c, prompt)
}

// ErrPasteIndicator may be returned from ReadLine as the error, in addition
// to valid line data. It indicates that bracketed paste mode is enabled and
// that the returned line consists only of pasted data. Programs may wish to
// interpret pasted data more literally than typed data.
export let err_paste_indicator = term::err_paste_indicator

// State contains the state of a terminal.
//
//x:fix inline
export alias State = term::State

// IsTerminal returns whether the given file descriptor is a terminal.
//
//x:fix inline
export function is_terminal(fd: integer) -> boolean {
    return term::is_terminal(fd)
}

// ReadPassword reads a line of input from a terminal without local echo.  This
// is commonly used for inputting passwords and other sensitive data. The slice
// returned does not include the \n.
//
//x:fix inline
export function read_password(fd: integer) -> ([byte], Error) {
    return term::read_password(fd)
}

// MakeRaw puts the terminal connected to the given file descriptor into raw
// mode and returns the previous state of the terminal so that it can be
// restored.
//
//x:fix inline
export function make_raw(fd: integer) -> (&State, Error) {
    return term::make_raw(fd)
}

// Restore restores the terminal connected to the given file descriptor to a
// previous state.
//
//x:fix inline
export function restore(fd: integer, old_state: &State) -> Error {
    return term::restore(fd, old_state)
}

// GetState returns the current state of a terminal which may be useful to
// restore the terminal after a signal.
//
//x:fix inline
export function get_state(fd: integer) -> (&State, Error) {
    return term::get_state(fd)
}

// GetSize returns the dimensions of the given terminal.
//
//x:fix inline
export function get_size(fd: integer) -> (integer, integer, Error) {
    return term::get_size(fd)
}
