// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build darwin || zos

module unix

import unsafe

// ReadDirent reads directory entries from fd and writes them into buf.
export function read_dirent(fd: integer, buf: [byte]) -> (integer, Error) {
    let base = ((new(uint64) as unsafe::Pointer) as (&uintptr))
    return getdirentries(fd, buf, base)
}
