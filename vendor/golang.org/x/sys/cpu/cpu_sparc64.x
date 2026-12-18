// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build sparc64

module cpu

// The L1 line is 32 bytes; false sharing is governed by the 64-byte L2 line.
const CACHE_LINE_SIZE = 64

function init_options() {
}
