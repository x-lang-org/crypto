// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import fmt
import net

// OpenChannelError is returned if the other side rejects an
// OpenChannel request.
export struct OpenChannelError {
    export reason: RejectionReason `json:"Reason" xml:"Reason,xdefault"`,
    export message: string `json:"Message" xml:"Message,xdefault"`,
}

export function (e: &OpenChannelError).error() -> string {
    return fmt::sprintf("ssh: rejected: %s (%q)", e.reason, e.message)
}

// ConnMetadata holds metadata for the connection.
export interface ConnMetadata {
    function user() -> string
    function session_id() -> [byte]
    function client_version() -> [byte]
    function server_version() -> [byte]
    function remote_addr() -> net::Addr
    function local_addr() -> net::Addr
}

// Conn represents an SSH connection for both server and client roles.
// Conn is the basis for implementing an application layer, such
// as ClientConn, which implements the traditional shell access for
// clients.
export interface Conn extends ConnMetadata {
    function send_request(name: string, want_reply: boolean, payload: [byte]) -> (boolean, [byte], Error)
    function open_channel(name: string, data: [byte]) -> (Channel, Channel<&Request>, Error)
    function close() -> Error
    function wait() -> Error
}

// AlgorithmsConnMetadata is a ConnMetadata that can return the algorithms
// negotiated between client and server in the last completed key exchange.
// The ConnMetadata passed to the ServerConfig callbacks implements it, as do
// the Conn returned by NewClientConn and the Conn embedded in Client and
// ServerConn. For a Conn returned by NewControlClientConn, Algorithms returns
// the zero value.
export interface AlgorithmsConnMetadata extends ConnMetadata {
    function algorithms() -> NegotiatedAlgorithms
}

// DiscardRequests consumes and rejects all requests from the
// passed-in channel.
export function discard_requests(in: Channel<&Request>) {
    for req in in {
        if req.want_reply {
            req.reply(false, nil)
        }
    }
}

// A connTransport represents the transport for a connection.
interface ConnTransport extends PacketConn {
    private function get_algorithms() -> NegotiatedAlgorithms
    private function get_session_id() -> [byte]
    private function wait_session() -> Error
}

// A connection represents an incoming connection.
struct Connection {
    transport: ConnTransport,
    private SshConn,
    private &Mux,
}

export function (c: &Connection).close() -> Error {
    return c.SshConn.conn.close()
}

// sshConn provides net.Conn metadata, but disallows direct reads and
// writes.
struct SshConn {
    conn: net::Conn,
    user_field: string,
    session_id_field: [byte],
    client_version_field: [byte],
    server_version_field: [byte],
}

function dup(src: [byte]) -> [byte] {
    let dst = ([byte])::with_length(src.length())
    dst.copy_from(src)
    return dst
}

export function (c: &SshConn).user() -> string {
    return c.user_field
}

export function (c: &SshConn).remote_addr() -> net::Addr {
    return c.conn.remote_addr()
}

export function (c: &SshConn).close() -> Error {
    return c.conn.close()
}

export function (c: &SshConn).local_addr() -> net::Addr {
    return c.conn.local_addr()
}

export function (c: &SshConn).session_id() -> [byte] {
    return dup(c.session_id_field)
}

export function (c: &SshConn).client_version() -> [byte] {
    return dup(c.client_version_field)
}

export function (c: &SshConn).server_version() -> [byte] {
    return dup(c.server_version_field)
}

export function (c: &Connection).algorithms() -> NegotiatedAlgorithms {
    return c.transport.get_algorithms()
}
