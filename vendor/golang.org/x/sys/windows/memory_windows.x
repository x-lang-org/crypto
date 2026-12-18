// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module windows

export const MEM_COMMIT = 0x00001000
export const MEM_RESERVE = 0x00002000
export const MEM_DECOMMIT = 0x00004000
export const MEM_RELEASE = 0x00008000
export const MEM_RESET = 0x00080000
export const MEM_TOP_DOWN = 0x00100000
export const MEM_WRITE_WATCH = 0x00200000
export const MEM_PHYSICAL = 0x00400000
export const MEM_RESET_UNDO = 0x01000000
export const MEM_LARGE_PAGES = 0x20000000
export const PAGE_NOACCESS = 0x00000001
export const PAGE_READONLY = 0x00000002
export const PAGE_READWRITE = 0x00000004
export const PAGE_WRITECOPY = 0x00000008
export const PAGE_EXECUTE = 0x00000010
export const PAGE_EXECUTE_READ = 0x00000020
export const PAGE_EXECUTE_READWRITE = 0x00000040
export const PAGE_EXECUTE_WRITECOPY = 0x00000080
export const PAGE_GUARD = 0x00000100
export const PAGE_NOCACHE = 0x00000200
export const PAGE_WRITECOMBINE = 0x00000400
export const PAGE_TARGETS_INVALID = 0x40000000
export const PAGE_TARGETS_NO_UPDATE = 0x40000000
export const QUOTA_LIMITS_HARDWS_MIN_DISABLE = 0x00000002
export const QUOTA_LIMITS_HARDWS_MIN_ENABLE = 0x00000001
export const QUOTA_LIMITS_HARDWS_MAX_DISABLE = 0x00000008
export const QUOTA_LIMITS_HARDWS_MAX_ENABLE = 0x00000004
