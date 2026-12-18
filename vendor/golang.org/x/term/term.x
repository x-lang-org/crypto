// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package term provides support functions for dealing with terminals, as
// commonly found on UNIX systems.
//
// Putting a terminal into raw mode is the most common requirement:
//
//	oldState, err := term.MakeRaw(int(os.Stdin.Fd()))
//	if err != nil {
//	        panic(err)
//	}
//	defer term.Restore(int(os.Stdin.Fd()), oldState)
//
// Note that on non-Unix systems os.Stdin.Fd() may not be 0.

module term

// State contains the state of a terminal.
export struct State {
    private State_1,
}

// IsTerminal returns whether the given file descriptor is a terminal.
export function is_terminal(fd: integer) -> boolean {
    return is_terminal_1(fd)
}

// MakeRaw puts the terminal connected to the given file descriptor into raw
// mode and returns the previous state of the terminal so that it can be
// restored.
export function make_raw(fd: integer) -> (&State, Error) {
    return make_raw_1(fd)
}

// GetState returns the current state of a terminal which may be useful to
// restore the terminal after a signal.
export function get_state(fd: integer) -> (&State, Error) {
    return get_state_1(fd)
}

// Restore restores the terminal connected to the given file descriptor to a
// previous state.
export function restore(fd: integer, old_state: &State) -> Error {
    return restore_1(fd, old_state)
}

// GetSize returns the visible dimensions of the given terminal.
//
// These dimensions don't include any scrollback buffer height.
export function get_size(fd: integer) -> (integer, integer, Error) {
    return get_size_1(fd)
}

// ReadPassword reads a line of input from a terminal without local echo.  This
// is commonly used for inputting passwords and other sensitive data. The slice
// returned does not include the \n.
export function read_password(fd: integer) -> ([byte], Error) {
    return read_password_1(fd)
}
