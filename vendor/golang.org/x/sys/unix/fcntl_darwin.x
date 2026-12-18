// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module unix

import unsafe

// FcntlInt performs a fcntl syscall on fd with the provided command and argument.
export function fcntl_int(fd: uintptr, cmd: integer, arg: integer) -> (integer, Error) {
    return fcntl_1((fd as integer), cmd, arg)
}

// FcntlFlock performs a fcntl syscall for the F_GETLK, F_SETLK or F_SETLKW command.
export function fcntl_flock(fd: uintptr, cmd: integer, lk: &Flock_t) -> Error {
    let (_, err) = fcntl_ptr((fd as integer), cmd, (lk as unsafe::Pointer))
    return err
}

// FcntlFstore performs a fcntl syscall for the F_PREALLOCATE command.
export function fcntl_fstore(fd: uintptr, cmd: integer, fstore: &Fstore_t) -> Error {
    let (_, err) = fcntl_ptr((fd as integer), cmd, (fstore as unsafe::Pointer))
    return err
}
