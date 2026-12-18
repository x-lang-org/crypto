// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module salsa20

import bytes
import encoding.hex
import testing

function from_hex(s: string) -> [byte] {
    let (ret, err) = hex::decode_string(s)
    if err != nil {
        panic(err)
    }
    return ret
}

// testVectors was taken from set 6 of the ECRYPT test vectors:
// http://www.ecrypt.eu.org/stream/svn/viewcvs.cgi/ecrypt/trunk/submissions/salsa20/full/verified.test-vectors?logsort=rev&rev=210&view=markup
let test_vectors = ([struct { key: [byte], iv: [byte], num_bytes: integer, xor: [byte] }]) { struct { key: [byte], iv: [byte], num_bytes: integer, xor: [byte] } { key: from_hex("0053A6F94C9FF24598EB3E91E4378ADD3083D6297CCF2275C81B6EC11467BA0D"), iv: from_hex("0D74DB42A91077DE"), num_bytes: 131072, xor: from_hex("C349B6A51A3EC9B712EAED3F90D8BCEE69B7628645F251A996F55260C62EF31FD6C6B0AEA94E136C9D984AD2DF3578F78E457527B03A0450580DD874F63B1AB9") }, struct { key: [byte], iv: [byte], num_bytes: integer, xor: [byte] } { key: from_hex("0558ABFE51A4F74A9DF04396E93C8FE23588DB2E81D4277ACD2073C6196CBF12"), iv: from_hex("167DE44BB21980E7"), num_bytes: 131072, xor: from_hex("C3EAAF32836BACE32D04E1124231EF47E101367D6305413A0EEB07C60698A2876E4D031870A739D6FFDDD208597AFF0A47AC17EDB0167DD67EBA84F1883D4DFD") }, struct { key: [byte], iv: [byte], num_bytes: integer, xor: [byte] } { key: from_hex("0A5DB00356A9FC4FA2F5489BEE4194E73A8DE03386D92C7FD22578CB1E71C417"), iv: from_hex("1F86ED54BB2289F0"), num_bytes: 131072, xor: from_hex("3CD23C3DC90201ACC0CF49B440B6C417F0DC8D8410A716D5314C059E14B1A8D9A9FB8EA3D9C8DAE12B21402F674AA95C67B1FC514E994C9D3F3A6E41DFF5BBA6") }, struct { key: [byte], iv: [byte], num_bytes: integer, xor: [byte] } { key: from_hex("0F62B5085BAE0154A7FA4DA0F34699EC3F92E5388BDE3184D72A7DD02376C91C"), iv: from_hex("288FF65DC42B92F9"), num_bytes: 131072, xor: from_hex("E00EBCCD70D69152725F9987982178A2E2E139C7BCBE04CA8A0E99E318D9AB76F988C8549F75ADD790BA4F81C176DA653C1A043F11A958E169B6D2319F4EEC1A") } }

export function test_salsa20(t: &testing::T) {
    let mutable in_buf: [byte] = nil
    let mutable out_buf: [byte] = nil
    let key_1: [byte; 32] = ([byte; 32])::zero()
    for (i, test) in test_vectors {
        if (test.num_bytes % 64) != 0 {
            t.errorf("#%d: numBytes is not a multiple of 64", i)
            continue
        }
        if test.num_bytes > in_buf.length() {
            in_buf = ([byte])::with_length(test.num_bytes)
            out_buf = ([byte])::with_length(test.num_bytes)
        }
        let in = in_buf[..<test.num_bytes]
        let mutable out = out_buf[..<test.num_bytes]
        key_1[..].copy_from(test.key)
        xor_key_stream(out, in, test.iv, &key_1)
        let mutable xor: [byte; 64] = ([byte; 64])::zero()
        while out.length() > 0 {
            {
                let mutable i_1 = 0
                while i_1 < 64 {
                    xor[i_1] ^= out[i_1]
                    i_1 += 1
                }
            }
            out = out[64..]
        }
        if not bytes::equal(xor[..], test.xor) {
            t.errorf("#%d: bad result", i)
        }
    }
}

let x_salsa20_test_data = ([struct { in: [byte], nonce: [byte], key: [byte], out: [byte] }]) { struct { in: [byte], nonce: [byte], key: [byte], out: [byte] } { in: ("Hello world!" as [byte]), nonce: ("24-byte nonce for xsalsa" as [byte]), key: ("this is 32-byte key for xsalsa20" as [byte]), out: ([byte]) { 0x00, 0x2d, 0x45, 0x13, 0x84, 0x3f, 0xc2, 0x40, 0xc4, 0x01, 0xe5, 0x41 } }, struct { in: [byte], nonce: [byte], key: [byte], out: [byte] } { in: ([byte])::with_length(64), nonce: ("24-byte nonce for xsalsa" as [byte]), key: ("this is 32-byte key for xsalsa20" as [byte]), out: ([byte]) { 0x48, 0x48, 0x29, 0x7f, 0xeb, 0x1f, 0xb5, 0x2f, 0xb6, 0x6d, 0x81, 0x60, 0x9b, 0xd5, 0x47, 0xfa, 0xbc, 0xbe, 0x70, 0x26, 0xed, 0xc8, 0xb5, 0xe5, 0xe4, 0x49, 0xd0, 0x88, 0xbf, 0xa6, 0x9c, 0x08, 0x8f, 0x5d, 0x8d, 0xa1, 0xd7, 0x91, 0x26, 0x7c, 0x2c, 0x19, 0x5a, 0x7f, 0x8c, 0xae, 0x9c, 0x4b, 0x40, 0x50, 0xd0, 0x8c, 0xe6, 0xd3, 0xa1, 0x51, 0xec, 0x26, 0x5f, 0x3a, 0x58, 0xe4, 0x76, 0x48 } } }

export function test_x_salsa20(t: &testing::T) {
    let key_1: [byte; 32] = ([byte; 32])::zero()
    for (i, test) in x_salsa20_test_data {
        let out = ([byte])::with_length(test.in.length())
        key_1[..].copy_from(test.key)
        xor_key_stream(out, test.in, test.nonce, &key_1)
        if not bytes::equal(out, test.out) {
            t.errorf("%d: expected %x, got %x", i, test.out, out)
        }
    }
}

let mutable key_array: [byte; 32]
let mutable key = &key_array
let mutable nonce: [byte; 8]
let msg = ([byte])::with_length(1 << 10)

export function benchmark_xor1_k(b: &testing::B) {
    b.stop_timer()
    let out = ([byte])::with_length(1024)
    b.start_timer()
    {
        let mutable i = 0
        while i < b.n {
            xor_key_stream(out, msg[..<1024], nonce[..], key)
            i += 1
        }
    }
    b.set_bytes(1024)
}
