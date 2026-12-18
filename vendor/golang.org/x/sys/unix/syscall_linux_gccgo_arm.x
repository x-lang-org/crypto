// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build linux && gccgo && arm

module unix

import syscall as syscall_pkg
import unsafe

function seek_1(fd: integer, offset: int64, whence: integer) -> (int64, syscall_pkg::Errno) {
    let newoffset: int64 = 0
    let offset_low = ((offset & 0xffffffff) as uint32)
    let offset_high = (((offset >> 32) & 0xffffffff) as uint32)
    let (_, _, err) = syscall6(SYS_LLSEEK, (fd as uintptr), (offset_high as uintptr), (offset_low as uintptr), (((&newoffset) as unsafe::Pointer) as uintptr), (whence as uintptr), 0)
    return (newoffset, err)
}
