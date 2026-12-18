// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import bytes
import crypto.rand
import encoding.binary
import strings
import testing

export function test_read_version(t: &testing::T) {
    let long_version = strings::repeat("SSH-2.0-bla", 50)[..<253]
    let multi_line_version = strings::repeat("ignored\r\n", 20) + "SSH-2.0-bla\r\n"
    let cases = ({string: string}) { "SSH-2.0-bla\r\n": "SSH-2.0-bla", "SSH-2.0-bla\n": "SSH-2.0-bla", multi_line_version: "SSH-2.0-bla", long_version + "\r\n": long_version }
    for (in, want) in cases {
        let (result, err) = read_version(bytes::new_buffer_string(in))
        if err != nil {
            t.errorf("readVersion(%q): %s", in, err)
        }
        let got = (result as string)
        if got != want {
            t.errorf("got %q, want %q", got, want)
        }
    }
}

export function test_read_version_error(t: &testing::T) {
    let too_long_version = strings::repeat("SSH-2.0-bla", 60) + "\r\n"
    let multi_line = strings::repeat("ignored\r\n", 50)
    let too_many_lines = strings::repeat("ignored\r\n", 2000)
    let too_long_line = strings::repeat("blah ", 100) + "\r\n"
    let cases = ([string]) { too_long_version, multi_line + too_long_version, too_many_lines + "SSH-2.0-bla\r\n", too_long_line + "SSH-2.0-bla\r\n" }
    for in in cases {
        {
            let (_, err) = read_version(bytes::new_buffer_string(in))
            if err == nil {
                t.errorf("readVersion(%q) should have failed", in)
            }
        }
    }
}

export function test_ignore_pre_version(t: &testing::T) {
    let longish_line = strings::repeat("blah ", 30) + "\r\n"
    let multi_line_version = strings::repeat(longish_line, 100) + "SSH-2.0-bla\r\n"
    {
        let (_, err) = read_version(bytes::new_buffer_string(multi_line_version))
        if err != nil {
            t.errorf("readVersion() got error %v, expected success", err)
        }
    }
}

export function test_exchange_versions_basic(t: &testing::T) {
    let v = "SSH-2.0-bla"
    let buf = bytes::new_buffer_string(v + "\r\n")
    let (them, err) = exchange_versions(buf, ("xyz" as [byte]))
    if err != nil {
        t.errorf("exchangeVersions: %v", err)
    }
    {
        let want = "SSH-2.0-bla"
        if (them as string) != want {
            t.errorf("got %q want %q for our version", them, want)
        }
    }
}

export function test_exchange_versions(t: &testing::T) {
    let cases = ([string]) { "not\x000allowed", "not allowed\x01\r\n" }
    for c in cases {
        let buf = bytes::new_buffer_string("SSH-2.0-bla\r\n")
        {
            let (_, err) = exchange_versions(buf, (c as [byte]))
            if err == nil {
                t.errorf("exchangeVersions(%q): should have failed", c)
            }
        }
    }
}

struct CloserBuffer {
    export bytes::Buffer,
}

export function (b: &CloserBuffer).close() -> Error {
    return nil
}

export function test_transport_max_packet_write(t: &testing::T) {
    let buf = &CloserBuffer {}
    let tr = new_transport(buf, rand::reader, true)
    let huge = ([byte])::with_length(MAX_PACKET + 1)
    let err = tr.write_packet(huge)
    if err == nil {
        t.errorf("transport accepted write for a huge packet.")
    }
}

export function test_transport_max_packet_reader(t: &testing::T) {
    let mutable header: [byte; 5] = ([byte; 5])::zero()
    let huge = ([byte])::with_length(MAX_PACKET + 128)
    binary::big_endian.put_uint32(header[0..], (huge.length() as uint32))
    header[4] = 0
    let buf = &CloserBuffer {}
    buf.write(header[..])
    buf.write(huge)
    let tr = new_transport(buf, rand::reader, true)
    let (_, err) = tr.read_packet()
    if err == nil {
        t.errorf("transport succeeded reading huge packet.")
    } else if not strings::contains(err.error(), "large") {
        t.errorf("got %q, should mention %q", err.error(), "large")
    }
}
