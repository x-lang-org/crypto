// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build arm && gc && linux

module unix

import syscall as syscall_pkg

// Underlying system call writes to newoffset via pointer.
// Implemented in assembly to avoid allocation.
extern function seek_1(fd: integer, offset: int64, whence: integer) -> (int64, syscall_pkg::Errno)
