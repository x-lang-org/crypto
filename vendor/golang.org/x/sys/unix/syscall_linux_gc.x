// Copyright 2018 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build linux && gc

module unix

// SyscallNoError may be used instead of Syscall for syscalls that don't fail.
export extern function syscall_no_error(trap: uintptr, a1: uintptr, a2: uintptr, a3: uintptr) -> (uintptr, uintptr)

// RawSyscallNoError may be used instead of RawSyscall for syscalls that don't
// fail.
export extern function raw_syscall_no_error(trap: uintptr, a1: uintptr, a2: uintptr, a3: uintptr) -> (uintptr, uintptr)
