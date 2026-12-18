// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cpu

import runtime

// byteOrder is a subset of encoding/binary.ByteOrder.
interface ByteOrder {
    function uint32([byte]) -> uint32
    function uint64([byte]) -> uint64
}

struct LittleEndian {
}

struct BigEndian {
}

export function (self_recv: LittleEndian).uint32(b: [byte]) -> uint32 {
    _ = b[3]
    return (b[0] as uint32) | ((b[1] as uint32) << 8) | ((b[2] as uint32) << 16) | ((b[3] as uint32) << 24)
}

export function (self_recv: LittleEndian).uint64(b: [byte]) -> uint64 {
    _ = b[7]
    return (b[0] as uint64) | ((b[1] as uint64) << 8) | ((b[2] as uint64) << 16) | ((b[3] as uint64) << 24) | ((b[4] as uint64) << 32) | ((b[5] as uint64) << 40) | ((b[6] as uint64) << 48) | ((b[7] as uint64) << 56)
}

export function (self_recv: BigEndian).uint32(b: [byte]) -> uint32 {
    _ = b[3]
    return (b[3] as uint32) | ((b[2] as uint32) << 8) | ((b[1] as uint32) << 16) | ((b[0] as uint32) << 24)
}

export function (self_recv: BigEndian).uint64(b: [byte]) -> uint64 {
    _ = b[7]
    return (b[7] as uint64) | ((b[6] as uint64) << 8) | ((b[5] as uint64) << 16) | ((b[4] as uint64) << 24) | ((b[3] as uint64) << 32) | ((b[2] as uint64) << 40) | ((b[1] as uint64) << 48) | ((b[0] as uint64) << 56)
}

// hostByteOrder returns littleEndian on little-endian machines and
// bigEndian on big-endian machines.
function host_byte_order() -> ByteOrder {
    when runtime::GOARCH is {
        "386" | "amd64" | "amd64p32" | "alpha" | "arm" | "arm64" | "loong64" | "mipsle" | "mips64le" | "mips64p32le" | "nios2" | "ppc64le" | "riscv" | "riscv64" | "sh" => {
            return LittleEndian {}
        }
        "armbe" | "arm64be" | "m68k" | "mips" | "mips64" | "mips64p32" | "ppc" | "ppc64" | "s390" | "s390x" | "shbe" | "sparc" | "sparc64" => {
            return BigEndian {}
        }
    }
    panic("unknown architecture")
}
