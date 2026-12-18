// Copyright 2022 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build hurd

module unix

import "C" as c
import unsafe

function ioctl(fd: integer, req: uint, arg: uintptr) -> Error {
    let mutable err: Error = nil
    _ = err
    let (r0, er) = C::ioctl(C::int(fd), C::ulong(req), C::uintptr_t(arg))
    if (r0 == -1) and (er != nil) {
        err = er
    }
    return err
}

function ioctl_ptr(fd: integer, req: uint, arg: unsafe::Pointer) -> Error {
    let mutable err: Error = nil
    _ = err
    let (r0, er) = C::ioctl(C::int(fd), C::ulong(req), C::uintptr_t((arg as uintptr)))
    if (r0 == -1) and (er != nil) {
        err = er
    }
    return err
}
