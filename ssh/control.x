// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import encoding.binary
import errors
import fmt
import io
import "golang.org/x/crypto/cryptobyte"

const MUX_PROTOCOL_VERSION = 4
const MUX_MSG_HELLO = 0x00000001
const MUX_C_PROXY = 0x1000000f
const MUX_S_PROXY = 0x8000000f

const CONTROL_PROXY_REQUEST_ID = 0

// handshakeControlProxy attempts to establish a transport connection with an
// OpenSSH ControlMaster socket in proxy mode. For details see:
// https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.mux
function handshake_control_proxy(rw: io::ReadWriteCloser) -> (ConnTransport, Error) {
    {
        let mutable err = control_proxy_write_packet(rw, function(b: &cryptobyte::Builder) {
            b.add_uint32(MUX_MSG_HELLO)
            b.add_uint32(MUX_PROTOCOL_VERSION)
        })
        if err != nil {
            return (nil, fmt::errorf("mux hello write failed: %w", err))
        }
    }
    {
        let mutable err_1 = control_proxy_write_packet(rw, function(b_1: &cryptobyte::Builder) {
            b_1.add_uint32(MUX_C_PROXY)
            b_1.add_uint32(CONTROL_PROXY_REQUEST_ID)
        })
        if err_1 != nil {
            return (nil, fmt::errorf("mux client proxy write failed: %w", err_1))
        }
    }
    let (mutable message_type, mutable body, mutable err_2) = control_proxy_read_message(rw)
    if err_2 != nil {
        return (nil, fmt::errorf("mux hello read failed: %w", err_2))
    }
    if message_type != MUX_MSG_HELLO {
        return (nil, fmt::errorf("expected hello response, got %v", message_type))
    }
    let v: uint32 = 0
    if not body.read_uint32(&v) {
        return (nil, errors::new("EOF reading mux protocol version"))
    }
    if v != MUX_PROTOCOL_VERSION {
        return (nil, fmt::errorf("mux server has unsupported version %v", v))
    }
    (message_type, body, err_2) = control_proxy_read_message(rw)
    if err_2 != nil {
        return (nil, fmt::errorf("mux server proxy read failed: %w", err_2))
    }
    if message_type != MUX_S_PROXY {
        return (nil, fmt::errorf("expected server proxy response, got %v", message_type))
    }
    let req_id: uint32 = 0
    if not body.read_uint32(&req_id) {
        return (nil, errors::new("EOF reading request id"))
    }
    if req_id != CONTROL_PROXY_REQUEST_ID {
        return (nil, fmt::errorf("expected request id %v, got %v", CONTROL_PROXY_REQUEST_ID, req_id))
    }
    return (&ControlProxyTransport { rw: rw }, nil)
}

// controlProxyTransport implements the connTransport interface for
// ControlMaster connections. Each controlMessage has zero length padding and
// no MAC.
struct ControlProxyTransport {
    rw: io::ReadWriteCloser,
}

export function (p: &ControlProxyTransport).close() -> Error {
    return p.rw.close()
}

function (p: &ControlProxyTransport).write_packet(control_message: [byte]) -> Error {
    return control_proxy_write_packet(p.rw, function(b: &cryptobyte::Builder) {
        b.add_uint8(0)
        b.add_bytes(control_message)
    })
}

function (p: &ControlProxyTransport).read_packet() -> ([byte], Error) {
    let (mutable buf, err) = control_proxy_read_packet(p.rw)
    if err != nil {
        return (nil, fmt::errorf("ssh: error reading control message: %w", err))
    }
    if buf.length() < 1 {
        return (nil, errors::new("ssh: EOF reading padding length"))
    }
    if buf[0] != 0 {
        return (nil, errors::new("ssh: unexpected non-zero padding in control message"))
    }
    buf = buf[1..]
    if buf.length() == 0 {
        return (nil, errors::new("ssh: zero length control message"))
    }
    return (buf, nil)
}

function (p: &ControlProxyTransport).get_algorithms() -> NegotiatedAlgorithms {
    return NegotiatedAlgorithms {}
}

function (p: &ControlProxyTransport).get_session_id() -> [byte] {
    return nil
}

function (p: &ControlProxyTransport).wait_session() -> Error {
    return nil
}

function control_proxy_write_packet(w: io::Writer, f: cryptobyte::BuilderContinuation) -> Error {
    let buf: [byte] = nil
    let b = cryptobyte::new_builder(buf)
    b.add_uint32_length_prefixed(f)
    let (out, mutable err) = b.bytes()
    if err != nil {
        return err
    }
    (_, err) = w.write(out)
    return err
}

function control_proxy_read_packet(r: io::Reader) -> (cryptobyte::StringValue, Error) {
    let l: uint32 = 0
    {
        let err = binary::read(r, binary::big_endian, &l)
        if err != nil {
            return (nil, err)
        }
    }
    if l > MAX_PACKET {
        return (nil, fmt::errorf("message length %v exceeds maximum %v", l, MAX_PACKET))
    }
    let buf = ([byte])::with_length(l)
    {
        let (_, err_1) = io::read_full(r, buf)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    return (buf, nil)
}

function control_proxy_read_message(r: io::Reader) -> (uint32, cryptobyte::StringValue, Error) {
    let mutable message_type: uint32 = 0
    _ = message_type
    let mutable body: cryptobyte::StringValue = nil
    _ = body
    let mutable err: Error = nil
    _ = err
    (body, err) = control_proxy_read_packet(r)
    if err != nil {
        return (0, nil, fmt::errorf("error reading message body: %w", err))
    }
    if not body.read_uint32(&message_type) {
        return (0, nil, errors::new("EOF reading message type"))
    }
    return (message_type, body, nil)
}
