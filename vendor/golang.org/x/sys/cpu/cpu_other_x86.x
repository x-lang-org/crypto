// Copyright 2024 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build 386 || amd64p32 || (amd64 && ((!darwin && !netbsd) || !gc))

module cpu

function darwin_supports_avx512() -> boolean {
    panic("only implemented for gc && amd64 && darwin")
}
