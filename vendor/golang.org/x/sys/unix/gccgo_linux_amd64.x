// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build gccgo && linux && amd64

module unix

import syscall as syscall_pkg

//extern gettimeofday
extern function real_gettimeofday(_: &Timeval, _: &byte) -> int32

function gettimeofday_1(tv: &Timeval) -> syscall_pkg::Errno {
    let r = real_gettimeofday(tv, nil)
    if r < 0 {
        return syscall_pkg::get_errno()
    }
    return 0
}
