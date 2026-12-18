// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build !go1.21 && (aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris || zos)

module unix

import syscall as syscall_pkg

export function auxv() -> ([[uintptr; 2]], Error) {
    return (nil, syscall_pkg::ENOTSUP)
}
