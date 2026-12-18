// Copyright 2020 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build darwin && !ios

module unix

function ptrace(request: integer, pid: integer, addr: uintptr, data: uintptr) -> Error {
    return ptrace1(request, pid, addr, data)
}
