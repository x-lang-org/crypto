// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import context
import errors
import fmt
import io
import math.rand
import net
import net.netip
import strconv
import strings
import sync
import time

// Listen requests the remote peer open a listening socket on
// addr. Incoming connections will be available by calling Accept on
// the returned net.Listener. The listener must be serviced, or the
// SSH connection may hang.
// N must be "tcp", "tcp4", "tcp6", or "unix".
//
// If the address is a hostname, it is sent to the remote peer as-is, without
// being resolved locally, and the Listener Addr method will return a zero IP.
export function (c: &Client).listen(n: string, addr: string) -> (net::Listener, Error) {
    when n is {
        "tcp" | "tcp4" | "tcp6" => {
            let (host, port_str, mutable err) = net::split_host_port(addr)
            if err != nil {
                return (nil, err)
            }
            let (port, _tmp) = strconv::parse_int(port_str, 10, 32)
            err = _tmp
            if err != nil {
                return (nil, err)
            }
            return c.listen_tcp_internal(host, (port as integer))
        }
        "unix" => {
            return c.listen_unix(addr)
        }
        _ => {
            return (nil, fmt::errorf("ssh: unsupported protocol: %s", n))
        }
    }
}

const OPEN_SSH_PREFIX = "OpenSSH_"

let port_randomizer = rand::new(rand::new_source(time::now().unix_nano()))

// isBrokenOpenSSHVersion returns true if the given version string
// specifies a version of OpenSSH that is known to have a bug in port
// forwarding.
function is_broken_open_ssh_version(version_str: string) -> boolean {
    let mutable i = strings::index(version_str, OPEN_SSH_PREFIX)
    if i < 0 {
        return false
    }
    i += OPEN_SSH_PREFIX.length()
    let mutable j = i
    while j < version_str.length() {
        if (version_str[j] < '0') or (version_str[j] > '9') {
            break
        }
        j += 1
    }
    let (version, _) = strconv::atoi(version_str[i..<j])
    return version < 6
}

// autoPortListenWorkaround simulates automatic port allocation by
// trying random ports repeatedly.
function (c: &Client).auto_port_listen_workaround(mutable laddr: &net::TCPAddr) -> (net::Listener, Error) {
    let mutable ssh_listener: net::Listener = nil
    let mutable err: Error = nil
    const TRIES = 10
    {
        let mutable i = 0
        while i < TRIES {
            let mutable addr = *laddr
            addr.port = 1024 + port_randomizer.intn(60000)
            (ssh_listener, err) = c.listen_tcp(&addr)
            if err == nil {
                laddr.port = addr.port
                return (ssh_listener, err)
            }
            i += 1
        }
    }
    return (nil, fmt::errorf("ssh: listen on random port failed after %d tries: %v", TRIES, err))
}

// RFC 4254 7.1
struct ChannelForwardMsg {
    addr: string,
    rport: uint32,
}

// handleForwards starts goroutines handling forwarded connections.
// It's called on first use by (*Client).ListenTCP to not launch
// goroutines until needed.
function (c: &Client).handle_forwards() {
    concurrently { c.forwards.handle_channels(c.handle_channel_open("forwarded-tcpip")) }
    concurrently { c.forwards.handle_channels(c.handle_channel_open("forwarded-streamlocal@openssh.com")) }
}

// ListenTCP requests the remote peer open a listening socket
// on laddr. Incoming connections will be available by calling
// Accept on the returned net.Listener.
//
// ListenTCP accepts an IP address, to provide a hostname use [Client.Listen]
// with "tcp", "tcp4", or "tcp6" network instead.
export function (c: &Client).listen_tcp(laddr: &net::TCPAddr) -> (net::Listener, Error) {
    c.handle_forwards_once.do(c.handle_forwards)
    if (laddr.port == 0) and is_broken_open_ssh_version((c.server_version() as string)) {
        return c.auto_port_listen_workaround(laddr)
    }
    return c.listen_tcp_internal(laddr.ip.string(), laddr.port)
}

function (c: &Client).listen_tcp_internal(host: string, mutable port: integer) -> (net::Listener, Error) {
    c.handle_forwards_once.do(c.handle_forwards)
    let m = ChannelForwardMsg { addr: host, rport: (port as uint32) }
    let (ok, resp, err) = c.send_request("tcpip-forward", true, marshal(&m))
    if err != nil {
        return (nil, err)
    }
    if not ok {
        return (nil, errors::new("ssh: tcpip-forward request denied by peer"))
    }
    if port == 0 {
        let p: struct { export port: uint32 `json:"Port" xml:"Port,xdefault"` } = struct { export port: uint32 `json:"Port" xml:"Port,xdefault"` } {}
        {
            let err_1 = unmarshal(resp, &p)
            if err_1 != nil {
                return (nil, err_1)
            }
        }
        port = (p.port as integer)
    }
    let mutable ip = net::i_pv4zero
    {
        let (parsed, err_2) = netip::parse_addr(host)
        if err_2 == nil {
            ip = (parsed.as_slice() as net::IP)
        }
    }
    let laddr = &net::TCPAddr { ip: ip, port: port }
    let addr = net::join_host_port(host, strconv::format_int((port as int64), 10))
    let ch = c.forwards.add("tcp", addr)
    return (&TcpListener { laddr: laddr, addr_field: addr, conn: c, in: ch }, nil)
}

// forwardList stores a mapping between remote
// forward requests and the tcpListeners.
struct ForwardList {
    export sync::Mutex,
    entries: [ForwardEntry],
}

// forwardEntry represents an established mapping of a laddr on a
// remote ssh server to a channel connected to a tcpListener.
struct ForwardEntry {
    addr: string,
    network: string,
    c: Channel<Forward>,
}

// forward represents an incoming forwarded tcpip connection. The
// arguments to add/remove/lookup should be address as specified in
// the original forward-request.
struct Forward {
    new_ch: NewChannel,
    raddr: net::Addr,
}

function (mutable l: &ForwardList).add(n: string, addr: string) -> Channel<Forward> {
    l.lock()
    defer l.unlock()
    let f = ForwardEntry { addr: addr, network: n, c: Channel<Forward>::new(1) }
    l.entries = l.entries.appending(f)
    return f.c
}

// See RFC 4254, section 7.2
struct ForwardedTCPPayload {
    export addr: string `json:"Addr" xml:"Addr,xdefault"`,
    export port: uint32 `json:"Port" xml:"Port,xdefault"`,
    export origin_addr: string `json:"OriginAddr" xml:"OriginAddr,xdefault"`,
    export origin_port: uint32 `json:"OriginPort" xml:"OriginPort,xdefault"`,
}

// parseTCPAddr parses the originating address from the remote into a *net.TCPAddr.
function parse_tcp_addr(addr: string, port: uint32) -> (&net::TCPAddr, Error) {
    if (port == 0) or (port > 65535) {
        return (nil, fmt::errorf("ssh: port number out of range: %d", port))
    }
    let (ip, err) = netip::parse_addr(addr)
    if err != nil {
        return (nil, fmt::errorf("ssh: cannot parse IP address %q", addr))
    }
    return (&net::TCPAddr { ip: (ip.as_slice() as net::IP), port: (port as integer) }, nil)
}

function (l: &ForwardList).handle_channels(in: Channel<NewChannel>) {
    for ch in in {
        let mutable addr: string = ""
        let mutable network: string = ""
        let mutable raddr: net::Addr = nil
        let mutable err: Error = nil
        {
            let channel_type = ch.channel_type()
            when channel_type is {
                "forwarded-tcpip" => {
                    let payload: ForwardedTCPPayload = ForwardedTCPPayload {}
                    {
                        err = unmarshal(ch.extra_data(), &payload)
                        if err != nil {
                            ch.reject(CONNECTION_FAILED, "could not parse forwarded-tcpip payload: " + err.error())
                            continue
                        }
                    }
                    addr = net::join_host_port(payload.addr, strconv::format_uint((payload.port as uint64), 10))
                    (raddr, err) = parse_tcp_addr(payload.origin_addr, payload.origin_port)
                    if err != nil {
                        ch.reject(CONNECTION_FAILED, err.error())
                        continue
                    }
                    network = "tcp"
                }
                "forwarded-streamlocal@openssh.com" => {
                    let payload_1: ForwardedStreamLocalPayload = ForwardedStreamLocalPayload {}
                    {
                        err = unmarshal(ch.extra_data(), &payload_1)
                        if err != nil {
                            ch.reject(CONNECTION_FAILED, "could not parse forwarded-streamlocal@openssh.com payload: " + err.error())
                            continue
                        }
                    }
                    addr = payload_1.socket_path
                    raddr = &net::UnixAddr { name: "@", net: "unix" }
                    network = "unix"
                }
                _ => {
                    panic(fmt::errorf("ssh: unknown channel type %s", channel_type))
                }
            }
        }
        {
            let ok = l.forward(network, addr, raddr, ch)
            if not ok {
                ch.reject(PROHIBITED, "no forward for address")
                continue
            }
        }
    }
}

// remove removes the forward entry, and the channel feeding its
// listener.
function (mutable l: &ForwardList).remove(n: string, addr: string) {
    l.lock()
    defer l.unlock()
    for (i, f) in l.entries {
        if (n == f.network) and (addr == f.addr) {
            l.entries = l.entries[..<i].extend(l.entries[i + 1..])
            close(f.c)
            return
        }
    }
}

// closeAll closes and clears all forwards.
function (mutable l: &ForwardList).close_all() {
    l.lock()
    defer l.unlock()
    for f in l.entries {
        close(f.c)
    }
    l.entries = nil
}

function (l: &ForwardList).forward(n: string, addr: string, raddr: net::Addr, ch: NewChannel) -> boolean {
    l.lock()
    defer l.unlock()
    for f in l.entries {
        if (n == f.network) and (addr == f.addr) {
            f.c.send(Forward { new_ch: ch, raddr: raddr })
            return true
        }
    }
    return false
}

struct TcpListener {
    laddr: &net::TCPAddr,
    addr_field: string,
    conn: &Client,
    in: Channel<Forward>,
}

// Accept waits for and returns the next connection to the listener.
export function (l: &TcpListener).accept() -> (net::Conn, Error) {
    let (s, ok) = l.in.receive()
    if not ok {
        return (nil, io::eof)
    }
    let (ch, incoming, err) = s.new_ch.accept()
    if err != nil {
        return (nil, err)
    }
    concurrently { discard_requests(incoming) }
    concurrently { io::copy(io::discard, ch.stderr()) }
    return (&ChanConn { Channel: ch, laddr: l.laddr, raddr: s.raddr }, nil)
}

// Close closes the listener.
export function (l: &TcpListener).close() -> Error {
    let (host, port, mutable err) = net::split_host_port(l.addr_field)
    if err != nil {
        return err
    }
    let (rport, _tmp) = strconv::parse_uint(port, 10, 32)
    err = _tmp
    if err != nil {
        return err
    }
    let m = ChannelForwardMsg { addr: host, rport: (rport as uint32) }
    l.conn.forwards.remove("tcp", l.addr_field)
    let (ok, _, _tmp_1) = l.conn.send_request("cancel-tcpip-forward", true, marshal(&m))
    err = _tmp_1
    if (err == nil) and not ok {
        err = errors::new("ssh: cancel-tcpip-forward failed")
    }
    return err
}

// Addr returns the listener's network address.
export function (l: &TcpListener).addr() -> net::Addr {
    return l.laddr
}

// DialContext initiates a connection to the addr from the remote host.
//
// The provided Context must be non-nil. If the context expires before the
// connection is complete, an error is returned. Once successfully connected,
// any expiration of the context will not affect the connection.
//
// See func Dial for additional information.
export function (c: &Client).dial_context(ctx: context::Context, n: string, addr: string) -> (net::Conn, Error) {
    {
        let err = ctx.err()
        if err != nil {
            return (nil, err)
        }
    }
    struct ConnErr {
        conn: net::Conn,
        err: Error,
    }
    let mutable ch = Channel<ConnErr>::new()
    concurrently { function() {
        let (conn, err_1) = c.dial(n, addr)
        wait race {
            ch.send(ConnErr { conn: conn, err: err_1 }) => {
            }
            ctx.done().receive() => {
                if conn != nil {
                    conn.close()
                }
            }
        }
    }() }
    wait race {
        let res = ch.receive() => {
            return (res.conn, res.err)
        }
        ctx.done().receive() => {
            return (nil, ctx.err())
        }
    }
}

// Dial initiates a connection to the addr from the remote host.
// The resulting connection has a zero LocalAddr() and RemoteAddr().
export function (c: &Client).dial(n: string, addr: string) -> (net::Conn, Error) {
    let mutable ch: Channel = nil
    when n is {
        "tcp" | "tcp4" | "tcp6" => {
            let (host, port_string, mutable err) = net::split_host_port(addr)
            if err != nil {
                return (nil, err)
            }
            let (port, _tmp) = strconv::parse_uint(port_string, 10, 16)
            err = _tmp
            if err != nil {
                return (nil, err)
            }
            (ch, err) = c.dial_1(net::i_pv4zero.string(), 0, host, (port as integer))
            if err != nil {
                return (nil, err)
            }
            let zero_addr = &net::TCPAddr { ip: net::i_pv4zero, port: 0 }
            return (&ChanConn { Channel: ch, laddr: zero_addr, raddr: zero_addr }, nil)
        }
        "unix" => {
            let mutable err_1: Error = nil
            (ch, err_1) = c.dial_stream_local(addr)
            if err_1 != nil {
                return (nil, err_1)
            }
            return (&ChanConn { Channel: ch, laddr: &net::UnixAddr { name: "@", net: "unix" }, raddr: &net::UnixAddr { name: addr, net: "unix" } }, nil)
        }
        _ => {
            return (nil, fmt::errorf("ssh: unsupported protocol: %s", n))
        }
    }
}

// DialTCP connects to the remote address raddr on the network net,
// which must be "tcp", "tcp4", or "tcp6".  If laddr is not nil, it is used
// as the local address for the connection.
export function (c: &Client).dial_tcp(n: string, mutable laddr: &net::TCPAddr, raddr: &net::TCPAddr) -> (net::Conn, Error) {
    if laddr == nil {
        laddr = &net::TCPAddr { ip: net::i_pv4zero, port: 0 }
    }
    let (ch, err) = c.dial_1(laddr.ip.string(), laddr.port, raddr.ip.string(), raddr.port)
    if err != nil {
        return (nil, err)
    }
    return (&ChanConn { Channel: ch, laddr: laddr, raddr: raddr }, nil)
}

// RFC 4254 7.2
struct ChannelOpenDirectMsg {
    raddr: string,
    rport: uint32,
    laddr: string,
    lport: uint32,
}

function (c: &Client).dial_1(laddr: string, lport: integer, raddr: string, rport: integer) -> (Channel, Error) {
    let msg = ChannelOpenDirectMsg { raddr: raddr, rport: (rport as uint32), laddr: laddr, lport: (lport as uint32) }
    let (ch, in, err) = c.open_channel("direct-tcpip", marshal(&msg))
    if err != nil {
        return (nil, err)
    }
    concurrently { discard_requests(in) }
    concurrently { io::copy(io::discard, ch.stderr()) }
    return (ch, nil)
}

struct TcpChan {
    export Channel,
}

// chanConn fulfills the net.Conn interface without
// the tcpChan having to hold laddr or raddr directly.
struct ChanConn {
    export Channel,
    laddr: net::Addr,
    raddr: net::Addr,
}

// LocalAddr returns the local network address.
export function (t: &ChanConn).local_addr() -> net::Addr {
    return t.laddr
}

// RemoteAddr returns the remote network address.
export function (t: &ChanConn).remote_addr() -> net::Addr {
    return t.raddr
}

// SetDeadline sets the read and write deadlines associated
// with the connection.
export function (t: &ChanConn).set_deadline(deadline: time::Time) -> Error {
    {
        let err = t.set_read_deadline(deadline)
        if err != nil {
            return err
        }
    }
    return t.set_write_deadline(deadline)
}

// SetReadDeadline sets the read deadline.
// A zero value for t means Read will not time out.
// After the deadline, the error from Read will implement net.Error
// with Timeout() == true.
export function (t: &ChanConn).set_read_deadline(deadline: time::Time) -> Error {
    return errors::new("ssh: tcpChan: deadline not supported")
}

// SetWriteDeadline exists to satisfy the net.Conn interface
// but is not implemented by this type.  It always returns an error.
export function (t: &ChanConn).set_write_deadline(deadline: time::Time) -> Error {
    return errors::new("ssh: tcpChan: deadline not supported")
}
