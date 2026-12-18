// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build gc

module cpu

extern function getisar0() -> uint64

extern function getisar1() -> uint64

extern function getpfr0() -> uint64

extern function getzfr0() -> uint64
