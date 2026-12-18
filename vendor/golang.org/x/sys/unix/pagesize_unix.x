// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris || zos

// For Unix, get the pagesize from the runtime.

module unix

import syscall as syscall_pkg

export function getpagesize() -> integer {
    return syscall_pkg::getpagesize()
}
