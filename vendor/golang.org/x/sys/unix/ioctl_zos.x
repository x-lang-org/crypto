// Copyright 2020 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build zos && s390x

module unix

import runtime
import unsafe

// IoctlSetInt performs an ioctl operation which sets an integer value
// on fd, using the specified request number.
export function ioctl_set_int(fd: integer, req: integer, value: integer) -> Error {
    return ioctl(fd, req, (value as uintptr))
}

// IoctlSetWinsize performs an ioctl on fd with a *Winsize argument.
//
// To change fd's window size, the req argument should be TIOCSWINSZ.
export function ioctl_set_winsize(fd: integer, req: integer, value: &Winsize) -> Error {
    return ioctl_ptr(fd, req, (value as unsafe::Pointer))
}

// IoctlSetTermios performs an ioctl on fd with a *Termios.
//
// The req value is expected to be TCSETS, TCSETSW, or TCSETSF
export function ioctl_set_termios(fd: integer, req: integer, value: &Termios) -> Error {
    if (req != TCSETS) and (req != TCSETSW) and (req != TCSETSF) {
        return ENOSYS
    }
    let err = tcsetattr(fd, (req as integer), value)
    runtime::keep_alive(value)
    return err
}

// IoctlGetInt performs an ioctl operation which gets an integer value
// from fd, using the specified request number.
//
// A few ioctl requests use the return value as an output parameter;
// for those, IoctlRetInt should be used instead of this function.
export function ioctl_get_int(fd: integer, req: integer) -> (integer, Error) {
    let value: integer = 0
    let err = ioctl_ptr(fd, req, ((&value) as unsafe::Pointer))
    return (value, err)
}

export function ioctl_get_winsize(fd: integer, req: integer) -> (&Winsize, Error) {
    let value: Winsize = Winsize {}
    let err = ioctl_ptr(fd, req, ((&value) as unsafe::Pointer))
    return (&value, err)
}

// IoctlGetTermios performs an ioctl on fd with a *Termios.
//
// The req value is expected to be TCGETS
export function ioctl_get_termios(fd: integer, req: integer) -> (&Termios, Error) {
    let value: Termios = Termios {}
    if req != TCGETS {
        return (&value, ENOSYS)
    }
    let err = tcgetattr(fd, &value)
    return (&value, err)
}
