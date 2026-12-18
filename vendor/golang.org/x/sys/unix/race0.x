// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build aix || (darwin && !race) || (linux && !race) || (freebsd && !race) || netbsd || openbsd || solaris || dragonfly || zos

module unix

import unsafe

const RACEENABLED = false

function race_acquire(addr: unsafe::Pointer) {
}

function race_release_merge(addr: unsafe::Pointer) {
}

function race_read_range(addr: unsafe::Pointer, len_1: integer) {
}

function race_write_range(addr: unsafe::Pointer, len_1: integer) {
}
