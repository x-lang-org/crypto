// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build darwin || dragonfly || freebsd || hurd || linux || netbsd || openbsd

module unix

import unsafe

// IoctlSetInt performs an ioctl operation which sets an integer value
// on fd, using the specified request number.
export function ioctl_set_int(fd: integer, req: uint, value: integer) -> Error {
    return ioctl(fd, req, (value as uintptr))
}

// IoctlSetPointerInt performs an ioctl operation which sets an
// integer value on fd, using the specified request number. The ioctl
// argument is called with a pointer to the integer value, rather than
// passing the integer value directly.
export function ioctl_set_pointer_int(fd: integer, req: uint, value: integer) -> Error {
    let v = (value as int32)
    return ioctl_ptr(fd, req, ((&v) as unsafe::Pointer))
}

// IoctlSetString performs an ioctl operation which sets a string value
// on fd, using the specified request number.
export function ioctl_set_string(fd: integer, req: uint, value: string) -> Error {
    let bs = (value as [byte]).appending(0)
    return ioctl_ptr(fd, req, ((&bs[0]) as unsafe::Pointer))
}

// IoctlSetWinsize performs an ioctl on fd with a *Winsize argument.
//
// To change fd's window size, the req argument should be TIOCSWINSZ.
export function ioctl_set_winsize(fd: integer, req: uint, value: &Winsize) -> Error {
    return ioctl_ptr(fd, req, (value as unsafe::Pointer))
}

// IoctlSetTermios performs an ioctl on fd with a *Termios.
//
// The req value will usually be TCSETA or TIOCSETA.
export function ioctl_set_termios(fd: integer, req: uint, value: &Termios) -> Error {
    return ioctl_ptr(fd, req, (value as unsafe::Pointer))
}

// IoctlGetInt performs an ioctl operation which gets an integer value
// from fd, using the specified request number.
//
// A few ioctl requests use the return value as an output parameter;
// for those, IoctlRetInt should be used instead of this function.
export function ioctl_get_int(fd: integer, req: uint) -> (integer, Error) {
    let value: integer = 0
    let err = ioctl_ptr(fd, req, ((&value) as unsafe::Pointer))
    return (value, err)
}

export function ioctl_get_winsize(fd: integer, req: uint) -> (&Winsize, Error) {
    let value: Winsize = Winsize {}
    let err = ioctl_ptr(fd, req, ((&value) as unsafe::Pointer))
    return (&value, err)
}

export function ioctl_get_termios(fd: integer, req: uint) -> (&Termios, Error) {
    let value: Termios = Termios {}
    let err = ioctl_ptr(fd, req, ((&value) as unsafe::Pointer))
    return (&value, err)
}
