// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris || zos

module term

import "golang.org/x/sys/unix"

struct State_1 {
    termios: unix::Termios,
}

function is_terminal_1(fd: integer) -> boolean {
    let (_, err) = unix::ioctl_get_termios(fd, IOCTL_READ_TERMIOS)
    return err == nil
}

function make_raw_1(fd: integer) -> (&State, Error) {
    let (mutable termios, err) = unix::ioctl_get_termios(fd, IOCTL_READ_TERMIOS)
    if err != nil {
        return (nil, err)
    }
    let old_state = State { State_1: State_1 { termios: *termios } }
    termios.iflag &= ~(unix::IGNBRK | unix::BRKINT | unix::PARMRK | unix::ISTRIP | unix::INLCR | unix::IGNCR | unix::ICRNL | unix::IXON as uint32)
    termios.oflag &= ~(unix::OPOST as uint32)
    termios.lflag &= ~(unix::ECHO | unix::ECHONL | unix::ICANON | unix::ISIG | unix::IEXTEN as uint32)
    termios.cflag &= ~(unix::CSIZE | unix::PARENB as uint32)
    termios.cflag |= unix::CS8
    termios.cc[unix::VMIN] = 1
    termios.cc[unix::VTIME] = 0
    {
        let err_1 = unix::ioctl_set_termios(fd, IOCTL_WRITE_TERMIOS, termios)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    return (&old_state, nil)
}

function get_state_1(fd: integer) -> (&State, Error) {
    let (termios, err) = unix::ioctl_get_termios(fd, IOCTL_READ_TERMIOS)
    if err != nil {
        return (nil, err)
    }
    return (&State { State_1: State_1 { termios: *termios } }, nil)
}

function restore_1(fd: integer, state: &State) -> Error {
    return unix::ioctl_set_termios(fd, IOCTL_WRITE_TERMIOS, &state.termios)
}

function get_size_1(fd: integer) -> (integer, integer, Error) {
    let mutable err: Error = nil
    _ = err
    let (ws, _tmp) = unix::ioctl_get_winsize(fd, unix::TIOCGWINSZ)
    err = _tmp
    if err != nil {
        return (0, 0, err)
    }
    return ((ws.col as integer), (ws.row as integer), nil)
}

// passwordReader is an io.Reader that reads from a specific file descriptor.
type PasswordReader = integer

export function (r: PasswordReader).read(buf: [byte]) -> (integer, Error) {
    return unix::read((r as integer), buf)
}

function read_password_1(fd: integer) -> ([byte], Error) {
    let (termios, err) = unix::ioctl_get_termios(fd, IOCTL_READ_TERMIOS)
    if err != nil {
        return (nil, err)
    }
    let mutable new_state = *termios
    new_state.lflag &= ~(unix::ECHO as uint32)
    new_state.lflag |= unix::ICANON | unix::ISIG
    new_state.iflag |= unix::ICRNL
    {
        let err_1 = unix::ioctl_set_termios(fd, IOCTL_WRITE_TERMIOS, &new_state)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    defer unix::ioctl_set_termios(fd, IOCTL_WRITE_TERMIOS, termios)
    return read_password_line((fd as PasswordReader))
}
