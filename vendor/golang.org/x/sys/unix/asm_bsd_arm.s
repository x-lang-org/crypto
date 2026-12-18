// Copyright 2021 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build (freebsd || netbsd || openbsd) && gc

#include "textflag.h"

// System call support for ARM BSD

// Just jump to package syscall's implementation for all these functions.
// The runtime may know about them.

TEXT	·syscall(SB),NOSPLIT,$0-28
	B	syscall·Syscall(SB)

TEXT	·syscall6(SB),NOSPLIT,$0-40
	B	syscall·Syscall6(SB)

TEXT	·syscall9(SB),NOSPLIT,$0-52
	B	syscall·Syscall9(SB)

TEXT	·raw_syscall(SB),NOSPLIT,$0-28
	B	syscall·RawSyscall(SB)

TEXT	·raw_syscall6(SB),NOSPLIT,$0-40
	B	syscall·RawSyscall6(SB)
