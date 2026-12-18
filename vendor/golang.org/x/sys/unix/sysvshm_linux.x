// Copyright 2021 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build linux

module unix

import runtime

// SysvShmCtl performs control operations on the shared memory segment
// specified by id.
export function sysv_shm_ctl(id: integer, mutable cmd: integer, desc: &SysvShmDesc) -> (integer, Error) {
    if (runtime::GOARCH == "arm") or (runtime::GOARCH == "mips64") or (runtime::GOARCH == "mips64le") {
        cmd |= IPC_64
    }
    return shmctl(id, cmd, desc)
}
