// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Plan 9 directory marshalling. See intro(5).

module plan9

import errors

export let err_short_stat = errors::new("stat buffer too short")
export let err_bad_stat = errors::new("malformed stat buffer")
export let err_bad_name = errors::new("bad character in file name")

// A Qid represents a 9P server's unique identification for a file.
export struct Qid {
    export path: uint64 `json:"Path" xml:"Path,xdefault"`,
    export vers: uint32 `json:"Vers" xml:"Vers,xdefault"`,
    export type: uint8 `json:"Type" xml:"Type,xdefault"`,
}

// A Dir contains the metadata for a file.
export struct Dir {
    export type: uint16 `json:"Type" xml:"Type,xdefault"`,
    export dev: uint32 `json:"Dev" xml:"Dev,xdefault"`,
    export qid: Qid `json:"Qid" xml:"Qid,xdefault"`,
    export mode: uint32 `json:"Mode" xml:"Mode,xdefault"`,
    export atime: uint32 `json:"Atime" xml:"Atime,xdefault"`,
    export mtime: uint32 `json:"Mtime" xml:"Mtime,xdefault"`,
    export length: int64 `json:"Length" xml:"Length,xdefault"`,
    export name: string `json:"Name" xml:"Name,xdefault"`,
    export uid: string `json:"Uid" xml:"Uid,xdefault"`,
    export gid: string `json:"Gid" xml:"Gid,xdefault"`,
    export muid: string `json:"Muid" xml:"Muid,xdefault"`,
}

let null_dir = Dir { type: ~(0 as uint16), dev: ~(0 as uint32), qid: Qid { path: ~(0 as uint64), vers: ~(0 as uint32), type: ~(0 as uint8) }, mode: ~(0 as uint32), atime: ~(0 as uint32), mtime: ~(0 as uint32), length: ~(0 as int64) }

// Null assigns special "don't touch" values to members of d to
// avoid modifying them during plan9.Wstat.
export function (d: &Dir).null() {
    *d = null_dir
}

// Marshal encodes a 9P stat message corresponding to d into b
//
// If there isn't enough space in b for a stat message, ErrShortStat is returned.
export function (d: &Dir).marshal(mutable b: [byte]) -> (integer, Error) {
    let mutable n: integer = 0
    _ = n
    n = STATFIXLEN + d.name.length() + d.uid.length() + d.gid.length() + d.muid.length()
    if n > b.length() {
        return (n, err_short_stat)
    }
    for c in d.name {
        if c == '/' {
            return (n, err_bad_name)
        }
    }
    b = pbit16(b, (n as uint16) - 2)
    b = pbit16(b, d.type)
    b = pbit32(b, d.dev)
    b = pbit8(b, d.qid.type)
    b = pbit32(b, d.qid.vers)
    b = pbit64(b, d.qid.path)
    b = pbit32(b, d.mode)
    b = pbit32(b, d.atime)
    b = pbit32(b, d.mtime)
    b = pbit64(b, (d.length as uint64))
    b = pstring(b, d.name)
    b = pstring(b, d.uid)
    b = pstring(b, d.gid)
    b = pstring(b, d.muid)
    return (n, nil)
}

// UnmarshalDir decodes a single 9P stat message from b and returns the resulting Dir.
//
// If b is too small to hold a valid stat message, ErrShortStat is returned.
//
// If the stat message itself is invalid, ErrBadStat is returned.
export function unmarshal_dir(mutable b: [byte]) -> (&Dir, Error) {
    if b.length() < STATFIXLEN {
        return (nil, err_short_stat)
    }
    let (size, buf) = gbit16(b)
    if b.length() != ((size as integer) + 2) {
        return (nil, err_bad_stat)
    }
    b = buf
    let mutable d: Dir = Dir {}
    (d.type, b) = gbit16(b)
    (d.dev, b) = gbit32(b)
    (d.qid.type, b) = gbit8(b)
    (d.qid.vers, b) = gbit32(b)
    (d.qid.path, b) = gbit64(b)
    (d.mode, b) = gbit32(b)
    (d.atime, b) = gbit32(b)
    (d.mtime, b) = gbit32(b)
    let (n, _tmp) = gbit64(b)
    b = _tmp
    d.length = (n as int64)
    let mutable ok: boolean = false
    {
        (d.name, b, ok) = gstring(b)
        if not ok {
            return (nil, err_bad_stat)
        }
    }
    {
        (d.uid, b, ok) = gstring(b)
        if not ok {
            return (nil, err_bad_stat)
        }
    }
    {
        (d.gid, b, ok) = gstring(b)
        if not ok {
            return (nil, err_bad_stat)
        }
    }
    {
        (d.muid, b, ok) = gstring(b)
        if not ok {
            return (nil, err_bad_stat)
        }
    }
    return (&d, nil)
}

// pbit8 copies the 8-bit number v to b and returns the remaining slice of b.
function pbit8(mutable b: [byte], v: uint8) -> [byte] {
    b[0] = (v as byte)
    return b[1..]
}

// pbit16 copies the 16-bit number v to b in little-endian order and returns the remaining slice of b.
function pbit16(mutable b: [byte], v: uint16) -> [byte] {
    b[0] = (v as byte)
    b[1] = ((v >> 8) as byte)
    return b[2..]
}

// pbit32 copies the 32-bit number v to b in little-endian order and returns the remaining slice of b.
function pbit32(mutable b: [byte], v: uint32) -> [byte] {
    b[0] = (v as byte)
    b[1] = ((v >> 8) as byte)
    b[2] = ((v >> 16) as byte)
    b[3] = ((v >> 24) as byte)
    return b[4..]
}

// pbit64 copies the 64-bit number v to b in little-endian order and returns the remaining slice of b.
function pbit64(mutable b: [byte], v: uint64) -> [byte] {
    b[0] = (v as byte)
    b[1] = ((v >> 8) as byte)
    b[2] = ((v >> 16) as byte)
    b[3] = ((v >> 24) as byte)
    b[4] = ((v >> 32) as byte)
    b[5] = ((v >> 40) as byte)
    b[6] = ((v >> 48) as byte)
    b[7] = ((v >> 56) as byte)
    return b[8..]
}

// pstring copies the string s to b, prepending it with a 16-bit length in little-endian order, and
// returning the remaining slice of b..
function pstring(mutable b: [byte], s: string) -> [byte] {
    b = pbit16(b, (s.length() as uint16))
    let n = b.copy_from(s)
    return b[n..]
}

// gbit8 reads an 8-bit number from b and returns it with the remaining slice of b.
function gbit8(b: [byte]) -> (uint8, [byte]) {
    return ((b[0] as uint8), b[1..])
}

// gbit16 reads a 16-bit number in little-endian order from b and returns it with the remaining slice of b.
function gbit16(b: [byte]) -> (uint16, [byte]) {
    return ((b[0] as uint16) | ((b[1] as uint16) << 8), b[2..])
}

// gbit32 reads a 32-bit number in little-endian order from b and returns it with the remaining slice of b.
function gbit32(b: [byte]) -> (uint32, [byte]) {
    return ((b[0] as uint32) | ((b[1] as uint32) << 8) | ((b[2] as uint32) << 16) | ((b[3] as uint32) << 24), b[4..])
}

// gbit64 reads a 64-bit number in little-endian order from b and returns it with the remaining slice of b.
function gbit64(b: [byte]) -> (uint64, [byte]) {
    let lo = (b[0] as uint32) | ((b[1] as uint32) << 8) | ((b[2] as uint32) << 16) | ((b[3] as uint32) << 24)
    let hi = (b[4] as uint32) | ((b[5] as uint32) << 8) | ((b[6] as uint32) << 16) | ((b[7] as uint32) << 24)
    return ((lo as uint64) | ((hi as uint64) << 32), b[8..])
}

// gstring reads a string from b, prefixed with a 16-bit length in little-endian order.
// It returns the string with the remaining slice of b and a boolean. If the length is
// greater than the number of bytes in b, the boolean will be false.
function gstring(mutable b: [byte]) -> (string, [byte], boolean) {
    let (n, _tmp) = gbit16(b)
    b = _tmp
    if (n as integer) > b.length() {
        return ("", b, false)
    }
    return ((b[..<n] as string), b[n..], true)
}
