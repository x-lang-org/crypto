// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build !amd64 && !386

module blake2s

let mutable use_sse4 = false
let mutable use_ssse3 = false
let mutable use_sse2 = false
