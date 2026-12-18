// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import bytes
import errors
import fmt
import net
import os
import slices
import strings
import sync
import time
import unicode
import unicode.utf8

// Client implements a traditional SSH client that supports shells,
// subprocesses, TCP port/streamlocal forwarding and tunneled dialing.
export struct Client {
    export Conn,
    handle_forwards_once: sync::Once,
    forwards: ForwardList,
    mu: sync::Mutex,
    channel_handlers: {string: Channel<NewChannel>},
}

// HandleChannelOpen returns a channel on which NewChannel requests
// for the given type are sent. If the type already is being handled,
// nil is returned. The channel is closed when the connection is closed.
export function (mutable c: &Client).handle_channel_open(channel_type: string) -> Channel<NewChannel> {
    c.mu.lock()
    defer c.mu.unlock()
    if c.channel_handlers == nil {
        let mutable c_1 = Channel<NewChannel>::new()
        close(c_1)
        return c_1
    }
    let mutable ch = c.channel_handlers[channel_type]
    if ch != nil {
        return nil
    }
    ch = Channel<NewChannel>::new(CHAN_SIZE)
    c.channel_handlers[channel_type] = ch
    return ch
}

// NewClient creates a Client on top of the given connection.
export function new_client(c: Conn, chans: Channel<NewChannel>, reqs: Channel<&Request>) -> &Client {
    let conn = &Client { Conn: c, channel_handlers: ({string: Channel<NewChannel>})::with_capacity(1) }
    concurrently { conn.handle_global_requests(reqs) }
    concurrently { conn.handle_channel_opens(chans) }
    concurrently { function() {
        conn.wait()
        conn.forwards.close_all()
    }() }
    return conn
}

// NewClientConn establishes an authenticated SSH connection using c
// as the underlying transport.  The Request and NewChannel channels
// must be serviced or the connection will hang.
export function new_client_conn(c: net::Conn, addr: string, config: &ClientConfig) -> (Conn, Channel<NewChannel>, Channel<&Request>, Error) {
    let mutable full_conf = *config
    full_conf.set_defaults()
    if full_conf.host_key_callback == nil {
        c.close()
        return (nil, nil, nil, errors::new("ssh: must specify HostKeyCallback"))
    }
    if full_conf.host_key_algorithms.length() > 0 {
        let algos = slices::delete_func(slices::clone(full_conf.host_key_algorithms), function(algo: string) -> boolean {
            return key_format_for_algorithm(algo) == ""
        })
        if algos.length() == 0 {
            c.close()
            return (nil, nil, nil, errors::new("ssh: no supported host key algorithms"))
        }
        full_conf.host_key_algorithms = algos
    }
    let mutable conn = &Connection { SshConn: SshConn { conn: c, user_field: full_conf.user } }
    {
        let err = conn.client_handshake(addr, &full_conf)
        if err != nil {
            c.close()
            return (nil, nil, nil, fmt::errorf("ssh: handshake failed: %w", err))
        }
    }
    conn.Mux = new_mux(conn.transport)
    return (conn, conn.Mux.incoming_channels, conn.Mux.incoming_requests, nil)
}

// NewControlClientConn establishes an SSH connection over an OpenSSH
// ControlMaster socket c in proxy mode.
//
// Note that this package only implements the client side of the multiplexing
// protocol. The provided net.Conn must be a local, secure connection (such as a
// Unix domain socket) connected to an already-running OpenSSH process acting as
// the ControlMaster.
//
// WARNING: Because proxy mode bypasses the standard cryptographic handshake
// passing a standard network connection (e.g., TCP) will result in plaintext
// data leakage.
//
// The Request and NewChannel channels must be serviced or the connection
// will hang.
export function new_control_client_conn(c: net::Conn) -> (Conn, Channel<NewChannel>, Channel<&Request>, Error) {
    let mutable conn = &Connection { SshConn: SshConn { conn: c } }
    let mutable err: Error = nil
    {
        (conn.transport, err) = handshake_control_proxy(c)
        if err != nil {
            return (nil, nil, nil, fmt::errorf("ssh: control proxy handshake failed: %w", err))
        }
    }
    conn.Mux = new_mux(conn.transport)
    return (conn, conn.Mux.incoming_channels, conn.Mux.incoming_requests, nil)
}

// clientHandshake performs the client side key exchange. See RFC 4253 Section
// 7.
function (mutable c: &Connection).client_handshake(dial_address: string, config: &ClientConfig) -> Error {
    if config.client_version != "" {
        c.client_version_field = (config.client_version as [byte])
    } else {
        c.client_version_field = (PACKAGE_VERSION as [byte])
    }
    let mutable err: Error = nil
    (c.server_version_field, err) = exchange_versions(c.SshConn.conn, c.client_version_field)
    if err != nil {
        return err
    }
    c.transport = new_client_transport(new_transport(c.SshConn.conn, config.rand, true), c.client_version_field, c.server_version_field, config, dial_address, c.SshConn.remote_addr())
    {
        let mutable err_1 = c.transport.wait_session()
        if err_1 != nil {
            return err_1
        }
    }
    c.session_id_field = c.transport.get_session_id()
    return c.client_authenticate(config)
}

// verifyHostKeySignature verifies the host key obtained in the key exchange.
// algo is the negotiated algorithm, and may be a certificate type.
function verify_host_key_signature(host_key: PublicKey, algo: string, result: &KexResult) -> Error {
    {
        let want = key_format_for_algorithm(algo)
        if (want == "") or (host_key.type() != want) {
            return fmt::errorf("ssh: invalid host key type %q, expected %q", host_key.type(), want)
        }
    }
    let (sig, rest, ok) = parse_signature_body(result.signature)
    if (rest.length() > 0) or not ok {
        return errors::new("ssh: signature parse error")
    }
    {
        let a = underlying_algo(algo)
        if sig.format != a {
            return fmt::errorf("ssh: invalid signature algorithm %q, expected %q", sig.format, a)
        }
    }
    return host_key.verify(result.h, sig)
}

// NewSession opens a new Session for this client. (A session is a remote
// execution of a program.)
export function (c: &Client).new_session() -> (&Session, Error) {
    let (ch, in, err) = c.open_channel("session", nil)
    if err != nil {
        return (nil, err)
    }
    return new_session(ch, in)
}

function (c: &Client).handle_global_requests(incoming: Channel<&Request>) {
    for r in incoming {
        r.reply(false, nil)
    }
}

// handleChannelOpens channel open messages from the remote side.
function (mutable c: &Client).handle_channel_opens(in: Channel<NewChannel>) {
    for ch in in {
        c.mu.lock()
        let mutable handler = c.channel_handlers[ch.channel_type()]
        c.mu.unlock()
        if handler != nil {
            handler.send(ch)
        } else {
            ch.reject(UNKNOWN_CHANNEL_TYPE, fmt::sprintf("unknown channel type: %v", ch.channel_type()))
        }
    }
    c.mu.lock()
    for (_, ch_1) in c.channel_handlers {
        close(ch_1)
    }
    c.channel_handlers = nil
    c.mu.unlock()
}

// Dial starts a client connection to the given SSH server. It is a
// convenience function that connects to the given network address,
// initiates the SSH handshake, and then sets up a Client.  For access
// to incoming channels and requests, use net.Dial with NewClientConn
// instead.
export function dial(network: string, addr: string, config: &ClientConfig) -> (&Client, Error) {
    let (conn, mutable err) = net::dial_timeout(network, addr, config.timeout)
    if err != nil {
        return (nil, err)
    }
    let (c, chans, reqs, _tmp) = new_client_conn(conn, addr, config)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    return (new_client(c, chans, reqs), nil)
}

// HostKeyCallback is the function type used for verifying server
// keys.  A HostKeyCallback must return nil if the host key is OK, or
// an error to reject it. It receives the hostname as passed to Dial
// or NewClientConn. The remote address is the RemoteAddr of the
// net.Conn underlying the SSH connection.
//
// New keys can be negotiated at any time during the lifetime of a
// connection. See RFC 4253, Section 9. A HostKeyCallback is called for the
// initial key exchange and for every subsequent one in which the server
// presents a host key different from the last one accepted for the same
// connection. If the callback returns an error, the connection is closed.
// Calls for the same connection are sequential, while calls for different
// connections sharing a [ClientConfig] may run concurrently.
export type HostKeyCallback = (hostname: string, remote: net::Addr, key: PublicKey) -> Error

// BannerCallback is the function type used for treat the banner sent by
// the server. A BannerCallback receives the message sent by the remote server.
export type BannerCallback = (message: string) -> Error

// ClientAuthContext contains information about the current state of the
// authentication process, passed to [ClientAuthCallback].
export struct ClientAuthContext {
    export metadata: ConnMetadata `json:"Metadata" xml:"Metadata,xdefault"`,
    export algorithms: NegotiatedAlgorithms `json:"Algorithms" xml:"Algorithms,xdefault"`,
    export allowed_methods: [string] `json:"AllowedMethods" xml:"AllowedMethods,xdefault"`,
    export partial_success_methods: [string] `json:"PartialSuccessMethods" xml:"PartialSuccessMethods,xdefault"`,
    export tried_methods: [string] `json:"TriedMethods" xml:"TriedMethods,xdefault"`,
}

// ClientAuthCallback is a hook invoked before each authentication attempt. It
// allows the client to dynamically select an authentication method based on the
// current context, server capabilities, or previous failures.
//
// The callback is invoked after the initial "none" authentication method, once
// the server's supported authentication methods are known.
//
// Return values:
//   - (AuthMethod, nil): The client will attempt this specific method next.
//     The returned method does NOT need to be present in [ClientConfig.Auth].
//     This allows for dynamic authentication strategies (e.g., prompting
//     for a password only if public key auth fails). Callers should inspect
//     [ClientAuthContext.TriedMethods] to avoid repeatedly returning the
//     same failing method.
//   - (nil, nil): The client selects from [ClientConfig.Auth] the first
//     instance of a method that has not been tried yet, or aborts if none
//     are left. If authentication is not successful, the callback is invoked
//     again before the following attempt.
//   - (nil, error): The authentication process is aborted immediately,
//     causing the ongoing SSH handshake to fail with the provided error.
//
// To bound resource use, the client caps the total number of authentication
// attempts (failures and partial successes combined) at 64. If the cap is
// exceeded the handshake aborts with an error.
export type ClientAuthCallback = (ctx: &ClientAuthContext) -> (AuthMethod, Error)

// A ClientConfig structure is used to configure a Client. It must not be
// modified after having been passed to an SSH function.
export struct ClientConfig {
    export Config,
    export user: string `json:"User" xml:"User,xdefault"`,
    export auth: [AuthMethod] `json:"Auth" xml:"Auth,xdefault"`,
    export host_key_callback: HostKeyCallback `json:"HostKeyCallback" xml:"HostKeyCallback,xdefault"`,
    export banner_callback: BannerCallback `json:"BannerCallback" xml:"BannerCallback,xdefault"`,
    export client_version: string `json:"ClientVersion" xml:"ClientVersion,xdefault"`,
    export host_key_algorithms: [string] `json:"HostKeyAlgorithms" xml:"HostKeyAlgorithms,xdefault"`,
    export timeout: time::Duration `json:"Timeout" xml:"Timeout,xdefault"`,
    export auth_callback: ClientAuthCallback `json:"AuthCallback" xml:"AuthCallback,xdefault"`,
}

// InsecureIgnoreHostKey returns a function that can be used for
// ClientConfig.HostKeyCallback to accept any host key. It should
// not be used for production code.
export function insecure_ignore_host_key() -> HostKeyCallback {
    return function(hostname: string, remote: net::Addr, key: PublicKey) -> Error {
        return nil
    }
}

struct FixedHostKey {
    key: PublicKey,
}

function (f: &FixedHostKey).check_1(hostname: string, remote: net::Addr, key: PublicKey) -> Error {
    if f.key == nil {
        return fmt::errorf("ssh: required host key was nil")
    }
    if not bytes::equal(key.marshal(), f.key.marshal()) {
        return fmt::errorf("ssh: host key mismatch")
    }
    return nil
}

// FixedHostKey returns a function for use in
// ClientConfig.HostKeyCallback to accept only a specific host key.
export function fixed_host_key(key: PublicKey) -> HostKeyCallback {
    let hk = &FixedHostKey { key: key }
    return hk.check_1
}

// BannerDisplayStderr returns a function that can be used for
// ClientConfig.BannerCallback to display banners on os.Stderr.
// Non-printable characters, other than newline, carriage return and
// tab, and invalid UTF-8 sequences are replaced with U+FFFD.
export function banner_display_stderr() -> BannerCallback {
    return function(banner: string) -> Error {
        let (_, err) = os::stderr.write_string(escape_banner(banner))
        return err
    }
}

// escapeBanner replaces each non-printable character, and each byte of
// an invalid UTF-8 sequence, with utf8.RuneError.
function escape_banner(s: string) -> string {
    return strings::map(function(r: character) -> character {
        if is_banner_printable(r) {
            return r
        }
        return utf8::RUNE_ERROR
    }, s)
}

function is_banner_printable(r: character) -> boolean {
    when r is {
        '\n' | '\r' | '\t' => {
            return true
        }
    }
    return unicode::is_graphic(r) or unicode::in(r, unicode::cf, unicode::co)
}
