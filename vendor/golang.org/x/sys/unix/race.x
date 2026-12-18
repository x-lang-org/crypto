// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build (darwin && race) || (linux && race) || (freebsd && race)

module unix

import runtime
import unsafe

const RACEENABLED = true

function race_acquire(addr: unsafe::Pointer) {
    runtime::race_acquire(addr)
}

function race_release_merge(addr: unsafe::Pointer) {
    runtime::race_release_merge(addr)
}

function race_read_range(addr: unsafe::Pointer, len_1: integer) {
    runtime::race_read_range(addr, len_1)
}

function race_write_range(addr: unsafe::Pointer, len_1: integer) {
    runtime::race_write_range(addr, len_1)
}
