// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module term

import os
import "golang.org/x/sys/windows"

struct State_1 {
    mode: uint32,
}

function is_terminal_1(fd: integer) -> boolean {
    let st: uint32 = 0
    let err = windows::get_console_mode((fd as windows::Handle), &st)
    return err == nil
}

// This is intended to be used on a console input handle.
// See https://learn.microsoft.com/en-us/windows/console/setconsolemode
function make_raw_1(fd: integer) -> (&State, Error) {
    let st: uint32 = 0
    {
        let err = windows::get_console_mode((fd as windows::Handle), &st)
        if err != nil {
            return (nil, err)
        }
    }
    let mutable raw = st & ~((windows::ENABLE_ECHO_INPUT | windows::ENABLE_PROCESSED_INPUT | windows::ENABLE_LINE_INPUT) as uint32)
    raw |= windows::ENABLE_VIRTUAL_TERMINAL_INPUT
    {
        let err_1 = windows::set_console_mode((fd as windows::Handle), raw)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    return (&State { State_1: State_1 { mode: st } }, nil)
}

function get_state_1(fd: integer) -> (&State, Error) {
    let st: uint32 = 0
    {
        let err = windows::get_console_mode((fd as windows::Handle), &st)
        if err != nil {
            return (nil, err)
        }
    }
    return (&State { State_1: State_1 { mode: st } }, nil)
}

function restore_1(fd: integer, state: &State) -> Error {
    return windows::set_console_mode((fd as windows::Handle), state.mode)
}

function get_size_1(fd: integer) -> (integer, integer, Error) {
    let info: windows::ConsoleScreenBufferInfo = windows::ConsoleScreenBufferInfo {}
    {
        let err_1 = windows::get_console_screen_buffer_info((fd as windows::Handle), &info)
        if err_1 != nil {
            return (0, 0, err_1)
        }
    }
    return ((((info.window.right - info.window.left) + 1) as integer), (((info.window.bottom - info.window.top) + 1) as integer), nil)
}

function read_password_1(fd: integer) -> ([byte], Error) {
    let mutable st: uint32 = 0
    {
        let err = windows::get_console_mode((fd as windows::Handle), &st)
        if err != nil {
            return (nil, err)
        }
    }
    let old = st
    st &= ~((windows::ENABLE_ECHO_INPUT | windows::ENABLE_LINE_INPUT) as uint32)
    st |= (windows::ENABLE_PROCESSED_OUTPUT | windows::ENABLE_PROCESSED_INPUT)
    {
        let err_1 = windows::set_console_mode((fd as windows::Handle), st)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    defer windows::set_console_mode((fd as windows::Handle), old)
    let h: windows::Handle = 0
    let (p, _) = windows::get_current_process()
    {
        let err_2 = windows::duplicate_handle(p, (fd as windows::Handle), p, &h, 0, false, windows::DUPLICATE_SAME_ACCESS)
        if err_2 != nil {
            return (nil, err_2)
        }
    }
    let f = os::new_file((h as uintptr), "stdin")
    defer f.close()
    return read_password_line(f)
}
