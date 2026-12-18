// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module plan9

import syscall as syscall_pkg

// Constants
// Invented values to support what package os expects.
export const O_CREAT = 0x02000
export const O_APPEND = 0x00400
export const O_NOCTTY = 0x00000
export const O_NONBLOCK = 0x00000
export const O_SYNC = 0x00000
export const O_ASYNC = 0x00000
export const S_IFMT = 0x1f000
export const S_IFIFO = 0x1000
export const S_IFCHR = 0x2000
export const S_IFDIR = 0x4000
export const S_IFBLK = 0x6000
export const S_IFREG = 0x8000
export const S_IFLNK = 0xa000
export const S_IFSOCK = 0xc000

// Errors
export let einval = syscall_pkg::new_error("bad arg in system call")
export let enotdir = syscall_pkg::new_error("not a directory")
export let eisdir = syscall_pkg::new_error("file is a directory")
export let enoent = syscall_pkg::new_error("file does not exist")
export let eexist = syscall_pkg::new_error("file already exists")
export let emfile = syscall_pkg::new_error("no free file descriptors")
export let eio = syscall_pkg::new_error("i/o error")
export let enametoolong = syscall_pkg::new_error("file name too long")
export let eintr = syscall_pkg::new_error("interrupted")
export let eperm = syscall_pkg::new_error("permission denied")
export let ebusy = syscall_pkg::new_error("no free devices")
export let etimedout = syscall_pkg::new_error("connection timed out")
export let eplan9 = syscall_pkg::new_error("not supported by plan 9")
// The following errors do not correspond to any
// Plan 9 system messages. Invented to support
// what package os and others expect.
export let eacces = syscall_pkg::new_error("access permission denied")
export let eafnosupport = syscall_pkg::new_error("address family not supported by protocol")
