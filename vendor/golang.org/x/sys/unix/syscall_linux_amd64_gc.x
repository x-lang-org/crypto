// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build amd64 && linux && gc

module unix

import syscall as syscall_pkg

//x:noescape
extern function gettimeofday_1(tv: &Timeval) -> syscall_pkg::Errno
