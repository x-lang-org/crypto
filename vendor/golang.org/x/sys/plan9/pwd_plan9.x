// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module plan9

import syscall as syscall_pkg

function fixwd() {
    syscall_pkg::fixwd()
}

export function getwd() -> (string, Error) {
    return syscall_pkg::getwd()
}

export function chdir(path: string) -> Error {
    return syscall_pkg::chdir(path)
}
