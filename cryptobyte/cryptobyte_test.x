// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module cryptobyte

import bytes
import errors
import fmt
import testing

function builder_bytes_eq(b: &Builder, want: [byte]...) -> Error {
    let got = b.bytes_or_panic()
    if not bytes::equal(got, want) {
        return fmt::errorf("Bytes() = %v, want %v", got, want)
    }
    return nil
}

export function test_continuation_error(t: &testing::T) {
    const ERROR_STR = "TestContinuationError"
    let b: Builder = Builder {}
    b.add_uint8_length_prefixed(function(b_1: &Builder) {
        b_1.add_uint8(1)
        panic(BuildError { err: errors::new(ERROR_STR) })
    })
    let (ret, err) = b.bytes()
    if ret != nil {
        t.error("expected nil result")
    }
    if err == nil {
        t.fatal("unexpected nil error")
    }
    {
        let s = err.error()
        if s != ERROR_STR {
            t.errorf("expected error %q, got %v", ERROR_STR, s)
        }
    }
}

export function test_continuation_non_error(t: &testing::T) {
    defer function() {
        recover()
    }()
    let b: Builder = Builder {}
    b.add_uint8_length_prefixed(function(b_1: &Builder) {
        b_1.add_uint8(1)
        panic(1)
    })
    t.error("Builder did not panic")
}

export function test_generated_panic(t: &testing::T) {
    defer function() {
        recover()
    }()
    let b: Builder = Builder {}
    b.add_uint8_length_prefixed(function(b_1: &Builder) {
        let p: &byte = nil
        *p = 0
    })
    t.error("Builder did not panic")
}

export function test_bytes(t: &testing::T) {
    let b: Builder = Builder {}
    let v = ("foobarbaz" as [byte])
    b.add_bytes(v[0..<3])
    b.add_bytes(v[3..<4])
    b.add_bytes(v[4..<9])
    {
        let err = builder_bytes_eq(&b, v...)
        if err != nil {
            t.error(err)
        }
    }
    let s = (b.bytes_or_panic() as StringValue)
    for w in ([string]) { "foo", "bar", "baz" } {
        let got: [byte] = nil
        if not s.read_bytes(&got, 3) {
            t.errorf("ReadBytes() = false, want true (w = %v)", w)
        }
        let want = (w as [byte])
        if not bytes::equal(got, want) {
            t.errorf("ReadBytes(): got = %v, want %v", got, want)
        }
    }
    if s.length() != 0 {
        t.errorf("len(s) = %d, want 0", s.length())
    }
}

export function test_uint8(t: &testing::T) {
    let b: Builder = Builder {}
    b.add_uint8(42)
    {
        let err = builder_bytes_eq(&b, 42)
        if err != nil {
            t.error(err)
        }
    }
    let s: StringValue = b.bytes_or_panic()
    let v: uint8 = 0
    if not s.read_uint8(&v) {
        t.error("ReadUint8() = false, want true")
    }
    if v != 42 {
        t.errorf("v = %d, want 42", v)
    }
    if s.length() != 0 {
        t.errorf("len(s) = %d, want 0", s.length())
    }
}

export function test_uint16(t: &testing::T) {
    let b: Builder = Builder {}
    b.add_uint16(65534)
    {
        let err = builder_bytes_eq(&b, 255, 254)
        if err != nil {
            t.error(err)
        }
    }
    let s: StringValue = b.bytes_or_panic()
    let v: uint16 = 0
    if not s.read_uint16(&v) {
        t.error("ReadUint16() == false, want true")
    }
    if v != 65534 {
        t.errorf("v = %d, want 65534", v)
    }
    if s.length() != 0 {
        t.errorf("len(s) = %d, want 0", s.length())
    }
}

export function test_uint24(t: &testing::T) {
    let b: Builder = Builder {}
    b.add_uint24(0xfffefd)
    {
        let err = builder_bytes_eq(&b, 255, 254, 253)
        if err != nil {
            t.error(err)
        }
    }
    let s: StringValue = b.bytes_or_panic()
    let v: uint32 = 0
    if not s.read_uint24(&v) {
        t.error("ReadUint24() = false, want true")
    }
    if v != 0xfffefd {
        t.errorf("v = %d, want fffefd", v)
    }
    if s.length() != 0 {
        t.errorf("len(s) = %d, want 0", s.length())
    }
}

export function test_uint24_truncation(t: &testing::T) {
    let b: Builder = Builder {}
    b.add_uint24(0x10111213)
    {
        let err = builder_bytes_eq(&b, 0x11, 0x12, 0x13)
        if err != nil {
            t.error(err)
        }
    }
}

export function test_uint32(t: &testing::T) {
    let b: Builder = Builder {}
    b.add_uint32(0xfffefdfc)
    {
        let err = builder_bytes_eq(&b, 255, 254, 253, 252)
        if err != nil {
            t.error(err)
        }
    }
    let s: StringValue = b.bytes_or_panic()
    let v: uint32 = 0
    if not s.read_uint32(&v) {
        t.error("ReadUint32() = false, want true")
    }
    if v != 0xfffefdfc {
        t.errorf("v = %x, want fffefdfc", v)
    }
    if s.length() != 0 {
        t.errorf("len(s) = %d, want 0", s.length())
    }
}

export function test_uint48(t: &testing::T) {
    let b: Builder = Builder {}
    let u: uint64 = 0xfefcff3cfdfc
    b.add_uint48(u)
    {
        let err = builder_bytes_eq(&b, 254, 252, 255, 60, 253, 252)
        if err != nil {
            t.error(err)
        }
    }
    let s: StringValue = b.bytes_or_panic()
    let v: uint64 = 0
    if not s.read_uint48(&v) {
        t.error("ReadUint48() = false, want true")
    }
    if v != u {
        t.errorf("v = %x, want %x", v, u)
    }
    if s.length() != 0 {
        t.errorf("len(s) = %d, want 0", s.length())
    }
}

export function test_uint64(t: &testing::T) {
    let b: Builder = Builder {}
    b.add_uint64(0xf2fefefcff3cfdfc)
    {
        let err = builder_bytes_eq(&b, 242, 254, 254, 252, 255, 60, 253, 252)
        if err != nil {
            t.error(err)
        }
    }
    let s: StringValue = b.bytes_or_panic()
    let v: uint64 = 0
    if not s.read_uint64(&v) {
        t.error("ReadUint64() = false, want true")
    }
    if v != 0xf2fefefcff3cfdfc {
        t.errorf("v = %x, want f2fefefcff3cfdfc", v)
    }
    if s.length() != 0 {
        t.errorf("len(s) = %d, want 0", s.length())
    }
}

export function test_u_multiple(t: &testing::T) {
    let b: Builder = Builder {}
    b.add_uint8(23)
    b.add_uint32(0xfffefdfc)
    b.add_uint16(42)
    {
        let err = builder_bytes_eq(&b, 23, 255, 254, 253, 252, 0, 42)
        if err != nil {
            t.error(err)
        }
    }
    let s: StringValue = b.bytes_or_panic()
    let x: uint8 = 0
    let y: uint32 = 0
    let z: uint16 = 0
    if not s.read_uint8(&x) or not s.read_uint32(&y) or not s.read_uint16(&z) {
        t.error("ReadUint8() = false, want true")
    }
    if (x != 23) or (y != 0xfffefdfc) or (z != 42) {
        t.errorf("x, y, z = %d, %d, %d; want 23, 4294901244, 5", x, y, z)
    }
    if s.length() != 0 {
        t.errorf("len(s) = %d, want 0", s.length())
    }
}

export function test_uint8_length_prefixed_simple(t: &testing::T) {
    let b: Builder = Builder {}
    b.add_uint8_length_prefixed(function(c: &Builder) {
        c.add_uint8(23)
        c.add_uint8(42)
    })
    {
        let err = builder_bytes_eq(&b, 2, 23, 42)
        if err != nil {
            t.error(err)
        }
    }
    let base: StringValue = b.bytes_or_panic()
    let child: StringValue = nil
    let x: uint8 = 0
    let y: uint8 = 0
    if not base.read_uint8_length_prefixed(&child) or not child.read_uint8(&x) or not child.read_uint8(&y) {
        t.error("parsing failed")
    }
    if (x != 23) or (y != 42) {
        t.errorf("want x, y == 23, 42; got %d, %d", x, y)
    }
    if base.length() != 0 {
        t.errorf("len(base) = %d, want 0", base.length())
    }
    if child.length() != 0 {
        t.errorf("len(child) = %d, want 0", child.length())
    }
}

export function test_uint8_length_prefixed_multi(t: &testing::T) {
    let b: Builder = Builder {}
    b.add_uint8_length_prefixed(function(c: &Builder) {
        c.add_uint8(23)
        c.add_uint8(42)
    })
    b.add_uint8(5)
    b.add_uint8_length_prefixed(function(c_1: &Builder) {
        c_1.add_uint8(123)
        c_1.add_uint8(234)
    })
    {
        let err = builder_bytes_eq(&b, 2, 23, 42, 5, 2, 123, 234)
        if err != nil {
            t.error(err)
        }
    }
    let s: StringValue = b.bytes_or_panic()
    let child: StringValue = nil
    let u: uint8 = 0
    let v: uint8 = 0
    let w: uint8 = 0
    let x: uint8 = 0
    let y: uint8 = 0
    if not s.read_uint8_length_prefixed(&child) or not child.read_uint8(&u) or not child.read_uint8(&v) or not s.read_uint8(&w) or not s.read_uint8_length_prefixed(&child) or not child.read_uint8(&x) or not child.read_uint8(&y) {
        t.error("parsing failed")
    }
    if (u != 23) or (v != 42) or (w != 5) or (x != 123) or (y != 234) {
        t.errorf("u, v, w, x, y = %d, %d, %d, %d, %d; want 23, 42, 5, 123, 234", u, v, w, x, y)
    }
    if s.length() != 0 {
        t.errorf("len(s) = %d, want 0", s.length())
    }
    if child.length() != 0 {
        t.errorf("len(child) = %d, want 0", child.length())
    }
}

export function test_uint8_length_prefixed_nested(t: &testing::T) {
    let b: Builder = Builder {}
    b.add_uint8_length_prefixed(function(c: &Builder) {
        c.add_uint8(5)
        c.add_uint8_length_prefixed(function(d: &Builder) {
            d.add_uint8(23)
            d.add_uint8(42)
        })
        c.add_uint8(123)
    })
    {
        let err = builder_bytes_eq(&b, 5, 5, 2, 23, 42, 123)
        if err != nil {
            t.error(err)
        }
    }
    let base: StringValue = b.bytes_or_panic()
    let child1: StringValue = nil
    let child2: StringValue = nil
    let u: uint8 = 0
    let v: uint8 = 0
    let w: uint8 = 0
    let x: uint8 = 0
    if not base.read_uint8_length_prefixed(&child1) {
        t.error("parsing base failed")
    }
    if not child1.read_uint8(&u) or not child1.read_uint8_length_prefixed(&child2) or not child1.read_uint8(&x) {
        t.error("parsing child1 failed")
    }
    if not child2.read_uint8(&v) or not child2.read_uint8(&w) {
        t.error("parsing child2 failed")
    }
    if (u != 5) or (v != 23) or (w != 42) or (x != 123) {
        t.errorf("u, v, w, x = %d, %d, %d, %d, want 5, 23, 42, 123", u, v, w, x)
    }
    if base.length() != 0 {
        t.errorf("len(base) = %d, want 0", base.length())
    }
    if child1.length() != 0 {
        t.errorf("len(child1) = %d, want 0", child1.length())
    }
    if base.length() != 0 {
        t.errorf("len(child2) = %d, want 0", child2.length())
    }
}

export function test_preallocated_buffer(t: &testing::T) {
    let buf: [byte; 5] = ([byte; 5])::zero()
    let b = new_builder(buf[0..<0])
    b.add_uint8(1)
    b.add_uint8_length_prefixed(function(c: &Builder) {
        c.add_uint8(3)
        c.add_uint8(4)
    })
    b.add_uint16(1286)
    let want = ([byte]) { 1, 2, 3, 4, 0 }
    if not bytes::equal(buf[..], want) {
        t.errorf("buf = %v want %v", buf, want)
    }
    {
        let err = builder_bytes_eq(b, 1, 2, 3, 4, 5, 6)
        if err != nil {
            t.error(err)
        }
    }
}

export function test_write_with_pending_child(t: &testing::T) {
    let b: Builder = Builder {}
    b.add_uint8_length_prefixed(function(c: &Builder) {
        c.add_uint8_length_prefixed(function(d: &Builder) {
            function() {
                defer function() {
                    if recover() == nil {
                        t.errorf("recover() = nil, want error; c.AddUint8() did not panic")
                    }
                }()
                c.add_uint8(2)
            }()
            defer function() {
                if recover() == nil {
                    t.errorf("recover() = nil, want error; b.AddUint8() did not panic")
                }
            }()
            b.add_uint8(2)
        })
        defer function() {
            if recover() == nil {
                t.errorf("recover() = nil, want error; b.AddUint8() did not panic")
            }
        }()
        b.add_uint8(2)
    })
}

export function test_set_error(t: &testing::T) {
    const ERROR_STR = "TestSetError"
    let b: Builder = Builder {}
    b.set_error(errors::new(ERROR_STR))
    let (ret, err) = b.bytes()
    if ret != nil {
        t.error("expected nil result")
    }
    if err == nil {
        t.fatal("unexpected nil error")
    }
    {
        let s = err.error()
        if s != ERROR_STR {
            t.errorf("expected error %q, got %v", ERROR_STR, s)
        }
    }
}

export function test_unwrite(t: &testing::T) {
    let mutable b: Builder = Builder {}
    b.add_bytes(([byte]) { 1, 2, 3, 4, 5 })
    b.unwrite(2)
    {
        let err = builder_bytes_eq(&b, 1, 2, 3)
        if err != nil {
            t.error(err)
        }
    }
    function() {
        defer function() {
            if recover() == nil {
                t.errorf("recover() = nil, want error; b.Unwrite() did not panic")
            }
        }()
        b.unwrite(4)
    }()
    b = Builder {}
    b.add_bytes(([byte]) { 1, 2, 3, 4, 5 })
    b.add_uint8_length_prefixed(function(b_1: &Builder) {
        b_1.add_bytes(([byte]) { 1, 2, 3, 4, 5 })
        defer function() {
            if recover() == nil {
                t.errorf("recover() = nil, want error; b.Unwrite() did not panic")
            }
        }()
        b_1.unwrite(6)
    })
    b = Builder {}
    b.add_bytes(([byte]) { 1, 2, 3, 4, 5 })
    b.add_uint8_length_prefixed(function(c: &Builder) {
        defer function() {
            if recover() == nil {
                t.errorf("recover() = nil, want error; b.Unwrite() did not panic")
            }
        }()
        b.unwrite(2)
    })
}

export function test_fixed_builder_length_prefixed(t: &testing::T) {
    let buf_cap = 10
    let inner = bytes::repeat(([byte]) { 0xff }, buf_cap - 2)
    let buf = ([byte])::with_capacity(buf_cap)
    let b = new_fixed_builder(buf)
    b.add_uint16_length_prefixed(function(b_1: &Builder) {
        b_1.add_bytes(inner)
    })
    {
        let got = b.bytes_or_panic()
        if got.length() != buf_cap {
            t.errorf("Expected output length to be %d, got %d", buf_cap, got.length())
        }
    }
}

export function test_fixed_builder_panic_reallocate(t: &testing::T) {
    defer function() {
        recover()
    }()
    let b = new_fixed_builder(([byte])::with_capacity(10))
    let b1 = new_fixed_builder(([byte])::with_capacity(10))
    b.add_uint16_length_prefixed(function(b_1: &Builder) {
        *b_1 = *b1
    })
    t.error("Builder did not panic")
}

export function test_asn1_int64(t: &testing::T) {
    let tests = ([struct { in: int64, want: [byte] }]) { struct { in: int64, want: [byte] } { in: -0x800000, want: ([byte]) { 2, 3, 128, 0, 0 } }, struct { in: int64, want: [byte] } { in: -256, want: ([byte]) { 2, 2, 255, 0 } }, struct { in: int64, want: [byte] } { in: -129, want: ([byte]) { 2, 2, 255, 127 } }, struct { in: int64, want: [byte] } { in: -128, want: ([byte]) { 2, 1, 128 } }, struct { in: int64, want: [byte] } { in: -1, want: ([byte]) { 2, 1, 255 } }, struct { in: int64, want: [byte] } { in: 0, want: ([byte]) { 2, 1, 0 } }, struct { in: int64, want: [byte] } { in: 1, want: ([byte]) { 2, 1, 1 } }, struct { in: int64, want: [byte] } { in: 2, want: ([byte]) { 2, 1, 2 } }, struct { in: int64, want: [byte] } { in: 127, want: ([byte]) { 2, 1, 127 } }, struct { in: int64, want: [byte] } { in: 128, want: ([byte]) { 2, 2, 0, 128 } }, struct { in: int64, want: [byte] } { in: 256, want: ([byte]) { 2, 2, 1, 0 } }, struct { in: int64, want: [byte] } { in: 0x800000, want: ([byte]) { 2, 4, 0, 128, 0, 0 } } }
    for (i, tt) in tests {
        let b: Builder = Builder {}
        b.add_asn1_int64(tt.in)
        {
            let err = builder_bytes_eq(&b, tt.want...)
            if err != nil {
                t.errorf("%v, (i = %d; in = %v)", err, i, tt.in)
            }
        }
        let n: int64 = 0
        let s = (b.bytes_or_panic() as StringValue)
        let ok = s.read_asn1_integer(&n)
        if not ok or (n != tt.in) {
            t.errorf("s.ReadASN1Integer(&n) = %v, n = %d; want true, n = %d (i = %d)", ok, n, tt.in, i)
        }
        if s.length() != 0 {
            t.errorf("len(s) = %d, want 0", s.length())
        }
    }
}

export function test_asn1_uint64(t: &testing::T) {
    let tests = ([struct { in: uint64, want: [byte] }]) { struct { in: uint64, want: [byte] } { in: 0, want: ([byte]) { 2, 1, 0 } }, struct { in: uint64, want: [byte] } { in: 1, want: ([byte]) { 2, 1, 1 } }, struct { in: uint64, want: [byte] } { in: 2, want: ([byte]) { 2, 1, 2 } }, struct { in: uint64, want: [byte] } { in: 127, want: ([byte]) { 2, 1, 127 } }, struct { in: uint64, want: [byte] } { in: 128, want: ([byte]) { 2, 2, 0, 128 } }, struct { in: uint64, want: [byte] } { in: 256, want: ([byte]) { 2, 2, 1, 0 } }, struct { in: uint64, want: [byte] } { in: 0x800000, want: ([byte]) { 2, 4, 0, 128, 0, 0 } }, struct { in: uint64, want: [byte] } { in: 0x7fffffffffffffff, want: ([byte]) { 2, 8, 127, 255, 255, 255, 255, 255, 255, 255 } }, struct { in: uint64, want: [byte] } { in: 0x8000000000000000, want: ([byte]) { 2, 9, 0, 128, 0, 0, 0, 0, 0, 0, 0 } }, struct { in: uint64, want: [byte] } { in: 0xffffffffffffffff, want: ([byte]) { 2, 9, 0, 255, 255, 255, 255, 255, 255, 255, 255 } } }
    for (i, tt) in tests {
        let b: Builder = Builder {}
        b.add_asn1_uint64(tt.in)
        {
            let err = builder_bytes_eq(&b, tt.want...)
            if err != nil {
                t.errorf("%v, (i = %d; in = %v)", err, i, tt.in)
            }
        }
        let n: uint64 = 0
        let s = (b.bytes_or_panic() as StringValue)
        let ok = s.read_asn1_integer(&n)
        if not ok or (n != tt.in) {
            t.errorf("s.ReadASN1Integer(&n) = %v, n = %d; want true, n = %d (i = %d)", ok, n, tt.in, i)
        }
        if s.length() != 0 {
            t.errorf("len(s) = %d, want 0", s.length())
        }
    }
}
