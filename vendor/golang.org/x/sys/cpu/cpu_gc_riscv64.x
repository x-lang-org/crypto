// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build gc

module cpu

// Can only be called when the vector extension is present.
// Implemented in cpu_riscv64.s.
extern function read_vlenb() -> uint
