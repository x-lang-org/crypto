// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build !aix && !darwin && !dragonfly && !freebsd && !linux && !netbsd && !openbsd && !zos && !windows && !solaris && !plan9

module term

import fmt
import runtime

struct State_1 {
}

function is_terminal_1(fd: integer) -> boolean {
    return false
}

function make_raw_1(fd: integer) -> (&State, Error) {
    return (nil, fmt::errorf("terminal: MakeRaw not implemented on %s/%s", runtime::GOOS, runtime::GOARCH))
}

function get_state_1(fd: integer) -> (&State, Error) {
    return (nil, fmt::errorf("terminal: GetState not implemented on %s/%s", runtime::GOOS, runtime::GOARCH))
}

function restore_1(fd: integer, state: &State) -> Error {
    return fmt::errorf("terminal: Restore not implemented on %s/%s", runtime::GOOS, runtime::GOARCH)
}

function get_size_1(fd: integer) -> (integer, integer, Error) {
    return (0, 0, fmt::errorf("terminal: GetSize not implemented on %s/%s", runtime::GOOS, runtime::GOARCH))
}

function read_password_1(fd: integer) -> ([byte], Error) {
    return (nil, fmt::errorf("terminal: ReadPassword not implemented on %s/%s", runtime::GOOS, runtime::GOARCH))
}
