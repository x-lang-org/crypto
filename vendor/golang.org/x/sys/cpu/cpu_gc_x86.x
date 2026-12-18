// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build (386 || amd64 || amd64p32) && gc

module cpu

// cpuid is implemented in cpu_gc_x86.s for gc compiler
// and in cpu_gccgo.c for gccgo.
extern function cpuid(eax_arg: uint32, ecx_arg: uint32) -> (uint32, uint32, uint32, uint32)

// xgetbv with ecx = 0 is implemented in cpu_gc_x86.s for gc compiler
// and in cpu_gccgo.c for gccgo.
extern function xgetbv() -> (uint32, uint32)
