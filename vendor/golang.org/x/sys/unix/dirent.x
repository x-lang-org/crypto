// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris || zos

module unix

import runtime
import unsafe

// readInt returns the size-bytes unsigned integer in native byte order at offset off.
function read_int(b: [byte], off: uintptr, size: uintptr) -> (uint64, boolean) {
    if b.length() < ((off + size) as integer) {
        return (0, false)
    }
    if IS_BIG_ENDIAN {
        return (read_int_be(b[off..], size), true)
    }
    return (read_int_le(b[off..], size), true)
}

function read_int_be(b: [byte], size: uintptr) -> uint64 {
    when size is {
        1 => {
            return (b[0] as uint64)
        }
        2 => {
            _ = b[1]
            return (b[1] as uint64) | ((b[0] as uint64) << 8)
        }
        4 => {
            _ = b[3]
            return (b[3] as uint64) | ((b[2] as uint64) << 8) | ((b[1] as uint64) << 16) | ((b[0] as uint64) << 24)
        }
        8 => {
            _ = b[7]
            return (b[7] as uint64) | ((b[6] as uint64) << 8) | ((b[5] as uint64) << 16) | ((b[4] as uint64) << 24) | ((b[3] as uint64) << 32) | ((b[2] as uint64) << 40) | ((b[1] as uint64) << 48) | ((b[0] as uint64) << 56)
        }
        _ => {
            panic("syscall: readInt with unsupported size")
        }
    }
}

function read_int_le(b: [byte], size: uintptr) -> uint64 {
    when size is {
        1 => {
            return (b[0] as uint64)
        }
        2 => {
            _ = b[1]
            return (b[0] as uint64) | ((b[1] as uint64) << 8)
        }
        4 => {
            _ = b[3]
            return (b[0] as uint64) | ((b[1] as uint64) << 8) | ((b[2] as uint64) << 16) | ((b[3] as uint64) << 24)
        }
        8 => {
            _ = b[7]
            return (b[0] as uint64) | ((b[1] as uint64) << 8) | ((b[2] as uint64) << 16) | ((b[3] as uint64) << 24) | ((b[4] as uint64) << 32) | ((b[5] as uint64) << 40) | ((b[6] as uint64) << 48) | ((b[7] as uint64) << 56)
        }
        _ => {
            panic("syscall: readInt with unsupported size")
        }
    }
}

// ParseDirent parses up to max directory entries in buf,
// appending the names to names. It returns the number of
// bytes consumed from buf, the number of entries added
// to names, and the new names slice.
export function parse_dirent(mutable buf: [byte], mutable max_1: integer, mutable names: [string]) -> (integer, integer, [string]) {
    let mutable count: integer = 0
    _ = count
    let origlen = buf.length()
    count = 0
    while (max_1 != 0) and (buf.length() > 0) {
        let (reclen, mutable ok) = dirent_reclen(buf)
        if not ok or (reclen > (buf.length() as uint64)) {
            return (origlen, count, names)
        }
        let rec = buf[..<reclen]
        buf = buf[reclen..]
        let (ino, _tmp) = dirent_ino(rec)
        ok = _tmp
        if not ok {
            break
        }
        if (ino == 0) and (runtime::GOOS != "linux") {
            continue
        }
        const NAMOFF = (unsafe::offsetof(Dirent {}.name) as uint64)
        let (namlen, _tmp_1) = dirent_namlen(rec)
        ok = _tmp_1
        if not ok or ((NAMOFF + namlen) > (rec.length() as uint64)) {
            break
        }
        let mutable name = rec[NAMOFF..<NAMOFF + namlen]
        for (i, c) in name {
            if c == 0 {
                name = name[..<i]
                break
            }
        }
        if ((name as string) == ".") or ((name as string) == "..") {
            continue
        }
        max_1 -= 1
        count += 1
        names = names.appending((name as string))
    }
    return (origlen - buf.length(), count, names)
}
