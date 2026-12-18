// Copyright 2010 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris || zos

// Unix environment variables.

module unix

import syscall as syscall_pkg

export function getenv(key: string) -> (string, boolean) {
    return syscall_pkg::getenv(key)
}

export function setenv(key: string, value: string) -> Error {
    return syscall_pkg::setenv(key, value)
}

export function clearenv() {
    syscall_pkg::clearenv()
}

export function environ() -> [string] {
    return syscall_pkg::environ()
}

export function unsetenv(key: string) -> Error {
    return syscall_pkg::unsetenv(key)
}
