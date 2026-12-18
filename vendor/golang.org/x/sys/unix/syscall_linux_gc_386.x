// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build linux && gc && 386

module unix

import syscall as syscall_pkg

// Underlying system call writes to newoffset via pointer.
// Implemented in assembly to avoid allocation.
extern function seek_1(fd: integer, offset: int64, whence: integer) -> (int64, syscall_pkg::Errno)

extern function socketcall(call: integer, a0: uintptr, a1: uintptr, a2: uintptr, a3: uintptr, a4: uintptr, a5: uintptr) -> (integer, syscall_pkg::Errno)

extern function rawsocketcall(call: integer, a0: uintptr, a1: uintptr, a2: uintptr, a3: uintptr, a4: uintptr, a5: uintptr) -> (integer, syscall_pkg::Errno)
