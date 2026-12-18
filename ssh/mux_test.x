// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import encoding.binary
import errors
import fmt
import io
import strings
import sync
import testing
import time

function mux_pair() -> (&Mux, &Mux) {
    let (a, b) = mem_pipe()
    let s = new_mux(a)
    let c = new_mux(b)
    return (s, c)
}

// Returns both ends of a channel, and the mux for the 2nd
// channel.
function channel_pair(t: &testing::T) -> (&Channel_1, &Channel_1, &Mux) {
    let (c, s) = mux_pair()
    let mutable res = Channel<&Channel_1>::new(1)
    concurrently { function() {
        let (new_ch, ok) = s.incoming_channels.receive()
        if not ok {
            t.error("no incoming channel")
            close(res)
            return
        }
        if new_ch.channel_type() != "chan" {
            t.errorf("got type %q want chan", new_ch.channel_type())
            new_ch.reject(PROHIBITED, fmt::sprintf("got type %q want chan", new_ch.channel_type()))
            close(res)
            return
        }
        let (ch, _, err) = new_ch.accept()
        if err != nil {
            t.errorf("accept: %v", err)
            close(res)
            return
        }
        res.send(assert_as<&Channel_1>(ch))
    }() }
    let (ch_1, err_1) = c.open_channel_1("chan", nil)
    if err_1 != nil {
        t.fatalf("OpenChannel: %v", err_1)
    }
    let w = res.receive()
    if w == nil {
        t.fatal("unable to get write channel")
    }
    return (w, ch_1, c)
}

// Test that stderr and stdout can be addressed from different
// goroutines. This is intended for use with the race detector.
export function test_mux_channel_extended_thread_safety(t: &testing::T) {
    let (writer, reader, mux) = channel_pair(t)
    defer writer.close()
    defer reader.close()
    defer mux.close()
    let wr: sync::WaitGroup = sync::WaitGroup {}
    let rd: sync::WaitGroup = sync::WaitGroup {}
    let magic = "hello world"
    wr.add(2)
    concurrently { function() {
        io::write_string(writer, magic)
        wr.done()
    }() }
    concurrently { function() {
        io::write_string(writer.stderr(), magic)
        wr.done()
    }() }
    rd.add(2)
    concurrently { function() {
        let (c, err) = io::read_all(reader)
        if (c as string) != magic {
            t.errorf("stdout read got %q, want %q (error %s)", c, magic, err)
        }
        rd.done()
    }() }
    concurrently { function() {
        let (c_1, err_1) = io::read_all(reader.stderr())
        if (c_1 as string) != magic {
            t.errorf("stderr read got %q, want %q (error %s)", c_1, magic, err_1)
        }
        rd.done()
    }() }
    wr.wait()
    writer.close_write()
    rd.wait()
}

export function test_mux_read_write(t: &testing::T) {
    let (s, c, mux) = channel_pair(t)
    defer s.close()
    defer c.close()
    defer mux.close()
    let magic = "hello world"
    let magic_ext = "hello stderr"
    let wg: sync::WaitGroup = sync::WaitGroup {}
    t.cleanup(wg.wait)
    wg.add(1)
    concurrently { function() {
        defer wg.done()
        let (_, mutable err) = s.write((magic as [byte]))
        if err != nil {
            t.errorf("Write: %v", err)
            return
        }
        (_, err) = s.extended(1).write((magic_ext as [byte]))
        if err != nil {
            t.errorf("Write: %v", err)
            return
        }
    }() }
    let buf: [byte; 1024] = ([byte; 1024])::zero()
    let (mutable n, mutable err_1) = c.read(buf[..])
    if err_1 != nil {
        t.fatalf("server Read: %v", err_1)
    }
    let mutable got = (buf[..<n] as string)
    if got != magic {
        t.fatalf("server: got %q want %q", got, magic)
    }
    (n, err_1) = c.extended(1).read(buf[..])
    if err_1 != nil {
        t.fatalf("server Read: %v", err_1)
    }
    got = (buf[..<n] as string)
    if got != magic_ext {
        t.fatalf("server: got %q want %q", got, magic)
    }
}

export function test_mux_channel_overflow(t: &testing::T) {
    let (reader, writer, mux) = channel_pair(t)
    defer reader.close()
    defer writer.close()
    defer mux.close()
    let wg: sync::WaitGroup = sync::WaitGroup {}
    t.cleanup(wg.wait)
    wg.add(1)
    concurrently { function() {
        defer wg.done()
        {
            let (_, err) = writer.write(([byte])::with_length(CHANNEL_WINDOW_SIZE))
            if err != nil {
                t.errorf("could not fill window: %v", err)
            }
        }
        writer.write(([byte])::with_length(1))
    }() }
    writer.remote_win.wait_writer_blocked()
    let mutable packet = ([byte])::with_length(1 + 4 + 4 + 1)
    packet[0] = MSG_CHANNEL_DATA
    marshal_uint32(packet[1..], writer.remote_id)
    marshal_uint32(packet[5..], (1 as uint32))
    packet[9] = 42
    {
        let err_1 = writer.mux.conn.write_packet(packet)
        if err_1 != nil {
            t.errorf("could not send packet")
        }
    }
    {
        let (_, err_2) = reader.send_request("hello", true, nil)
        if err_2 == nil {
            t.errorf("SendRequest succeeded.")
        }
    }
}

export function test_mux_channel_read_unblock(t: &testing::T) {
    let (reader, writer, mux) = channel_pair(t)
    defer reader.close()
    defer writer.close()
    defer mux.close()
    let wg: sync::WaitGroup = sync::WaitGroup {}
    t.cleanup(wg.wait)
    wg.add(1)
    concurrently { function() {
        defer wg.done()
        {
            let (_, err) = writer.write(([byte])::with_length(CHANNEL_WINDOW_SIZE))
            if err != nil {
                t.errorf("could not fill window: %v", err)
            }
        }
        {
            let (_, err_1) = writer.write(([byte])::with_length(1))
            if err_1 != nil {
                t.errorf("Write: %v", err_1)
            }
        }
        writer.close()
    }() }
    writer.remote_win.wait_writer_blocked()
    let buf = ([byte])::with_length(32768)
    loop {
        let (_, err_2) = reader.read(buf)
        if err_2 == io::eof {
            break
        }
        if err_2 != nil {
            t.fatalf("Read: %v", err_2)
        }
    }
}

export function test_mux_channel_close_write_unblock(t: &testing::T) {
    let (reader, writer, mux) = channel_pair(t)
    defer reader.close()
    defer writer.close()
    defer mux.close()
    let wg: sync::WaitGroup = sync::WaitGroup {}
    t.cleanup(wg.wait)
    wg.add(1)
    concurrently { function() {
        defer wg.done()
        {
            let (_, err) = writer.write(([byte])::with_length(CHANNEL_WINDOW_SIZE))
            if err != nil {
                t.errorf("could not fill window: %v", err)
            }
        }
        {
            let (_, err_1) = writer.write(([byte])::with_length(1))
            if err_1 != io::eof {
                t.errorf("got %v, want EOF for unblock write", err_1)
            }
        }
    }() }
    writer.remote_win.wait_writer_blocked()
    reader.close()
}

// shutdownConn is a packetConn whose reads fail once readErr is closed. Close
// closes closing and blocks until release is closed; writes fail after Close
// returns.
struct ShutdownConn {
    read_err: Channel<struct {}>,
    closing: Channel<struct {}>,
    release: Channel<struct {}>,
    on_write: (p: [byte]) -> unit,
    once: sync::Once,
    mu: sync::Mutex,
    closed: boolean,
}

function new_shutdown_conn() -> &ShutdownConn {
    return &ShutdownConn { read_err: Channel<struct {}>::new(), closing: Channel<struct {}>::new(), release: Channel<struct {}>::new() }
}

function (c: &ShutdownConn).read_packet() -> ([byte], Error) {
    c.read_err.receive()
    return (nil, io::eof)
}

function (c: &ShutdownConn).write_packet(p: [byte]) -> Error {
    c.mu.lock()
    defer c.mu.unlock()
    if c.closed {
        return io::eof
    }
    if c.on_write != nil {
        c.on_write(p)
    }
    return nil
}

export function (mutable c: &ShutdownConn).close() -> Error {
    c.once.do(function() {
        close(c.closing)
    })
    c.release.receive()
    c.mu.lock()
    c.closed = true
    c.mu.unlock()
    return nil
}

export function test_mux_open_channel_during_shutdown(t: &testing::T) {
    let mutable conn = new_shutdown_conn()
    t.cleanup(function() {
        close(conn.release)
    })
    conn.on_write = function(p: [byte]) {
        if p[0] == MSG_CHANNEL_OPEN {
            t.error("channel open sent after the mux shut down")
        }
    }
    let m = new_mux(conn)
    close(conn.read_err)
    conn.closing.receive()
    let mutable errc = Channel<Error>::new(1)
    concurrently { function() {
        let (_, _, err) = m.open_channel("chan", nil)
        errc.send(err)
    }() }
    wait race {
        let err_1 = errc.receive() => {
            if err_1 != io::eof {
                t.errorf("OpenChannel: got %v, want io.EOF", err_1)
            }
        }
        time::after(10 * time::SECOND).receive() => {
            t.fatal("OpenChannel blocked while the mux was shutting down")
        }
    }
}

export function test_mux_open_channel_connection_lost(t: &testing::T) {
    let mutable conn = new_shutdown_conn()
    close(conn.release)
    conn.on_write = function(p: [byte]) {
        if p[0] == MSG_CHANNEL_OPEN {
            close(conn.read_err)
        }
    }
    let m = new_mux(conn)
    {
        let (_, _, err) = m.open_channel("chan", nil)
        if err != io::eof {
            t.errorf("OpenChannel: got %v, want io.EOF", err)
        }
    }
}

export function test_mux_connection_close_write_unblock(t: &testing::T) {
    let (reader, writer, mux) = channel_pair(t)
    defer reader.close()
    defer writer.close()
    defer mux.close()
    let wg: sync::WaitGroup = sync::WaitGroup {}
    t.cleanup(wg.wait)
    wg.add(1)
    concurrently { function() {
        defer wg.done()
        {
            let (_, err) = writer.write(([byte])::with_length(CHANNEL_WINDOW_SIZE))
            if err != nil {
                t.errorf("could not fill window: %v", err)
            }
        }
        {
            let (_, err_1) = writer.write(([byte])::with_length(1))
            if err_1 != io::eof {
                t.errorf("got %v, want EOF for unblock write", err_1)
            }
        }
    }() }
    writer.remote_win.wait_writer_blocked()
    mux.close()
}

export function test_mux_reject(t: &testing::T) {
    let (client, server) = mux_pair()
    defer server.close()
    defer client.close()
    let wg: sync::WaitGroup = sync::WaitGroup {}
    t.cleanup(wg.wait)
    wg.add(1)
    concurrently { function() {
        defer wg.done()
        let (ch, ok) = server.incoming_channels.receive()
        if not ok {
            t.error("cannot accept channel")
            return
        }
        if (ch.channel_type() != "ch") or ((ch.extra_data() as string) != "extra") {
            t.errorf("unexpected channel: %q, %q", ch.channel_type(), ch.extra_data())
            ch.reject((UNKNOWN_CHANNEL_TYPE as RejectionReason), UNKNOWN_CHANNEL_TYPE.string())
            return
        }
        ch.reject((42 as RejectionReason), "message")
    }() }
    let (ch_1, err) = client.open_channel_1("ch", ("extra" as [byte]))
    if ch_1 != nil {
        t.fatal("openChannel not rejected")
    }
    let (ocf, ok_1) = try_as<&OpenChannelError>(err)
    if not ok_1 {
        t.errorf("got %#v want *OpenChannelError", err)
    } else if (ocf.reason != 42) or (ocf.message != "message") {
        t.errorf("got %#v, want {Reason: 42, Message: %q}", ocf, "message")
    }
    let want = "ssh: rejected: unknown reason 42 (\"message\")"
    if err.error() != want {
        t.errorf("got %q, want %q", err.error(), want)
    }
}

export function test_mux_channel_request(t: &testing::T) {
    let (client, server, mux) = channel_pair(t)
    defer server.close()
    defer client.close()
    defer mux.close()
    let mutable received: integer = 0
    let wg: sync::WaitGroup = sync::WaitGroup {}
    t.cleanup(wg.wait)
    wg.add(1)
    concurrently { function() {
        for r in server.incoming_requests {
            received += 1
            r.reply(r.type == "yes", nil)
        }
        wg.done()
    }() }
    let (_, mutable err) = client.send_request("yes", false, nil)
    if err != nil {
        t.fatalf("SendRequest: %v", err)
    }
    let (mutable ok, _tmp) = client.send_request("yes", true, nil)
    err = _tmp
    if err != nil {
        t.fatalf("SendRequest: %v", err)
    }
    if not ok {
        t.errorf("SendRequest(yes): %v", ok)
    }
    (ok, err) = client.send_request("no", true, nil)
    if err != nil {
        t.fatalf("SendRequest: %v", err)
    }
    if ok {
        t.errorf("SendRequest(no): %v", ok)
    }
    client.close()
    wg.wait()
    if received != 3 {
        t.errorf("got %d requests, want %d", received, 3)
    }
}

export function test_mux_unknown_channel_requests(t: &testing::T) {
    let (client_pipe, server_pipe) = mem_pipe()
    let client = new_mux(client_pipe)
    defer server_pipe.close()
    defer client.close()
    let mutable k_done = Channel<Error>::new(1)
    concurrently { function() {
        let mutable err = server_pipe.write_packet(marshal(ChannelRequestMsg { peers_id: 1, request: "keepalive@openssh.com", want_reply: false, request_specific_data: ([byte])::with_length(0) }))
        if err != nil {
            k_done.send(fmt::errorf("send: %w", err))
            return
        }
        err = server_pipe.write_packet(marshal(ChannelRequestMsg { peers_id: 2, request: "keepalive@openssh.com", want_reply: true, request_specific_data: ([byte])::with_length(0) }))
        if err != nil {
            k_done.send(fmt::errorf("send: %w", err))
            return
        }
        let (mutable packet, _tmp) = server_pipe.read_packet()
        err = _tmp
        if err != nil {
            k_done.send(fmt::errorf("read packet: %w", err))
            return
        }
        let (decoded, _tmp_1) = decode(packet)
        err = _tmp_1
        if err != nil {
            k_done.send(fmt::errorf("decode failed: %w", err))
            return
        }
        when decoded is {
            &ChannelRequestFailureMsg as msg => {
                if msg.peers_id != 2 {
                    k_done.send(fmt::errorf("received response to wrong message: %v", msg))
                    return
                }
            }
            _ => {
                let msg = decoded
                k_done.send(fmt::errorf("unexpected channel message: %v", msg))
                return
            }
        }
        k_done.send(nil)
        (packet, err) = server_pipe.read_packet()
        if err != nil {
            k_done.send(fmt::errorf("read packet: %w", err))
            return
        }
        if packet[0] != MSG_GLOBAL_REQUEST {
            k_done.send(errors::new("expected global request"))
            return
        }
        err = server_pipe.write_packet(marshal(GlobalRequestFailureMsg { data: ([byte])::with_length(0) }))
        if err != nil {
            k_done.send(fmt::errorf("failed to send failure msg: %w", err))
            return
        }
        close(k_done)
    }() }
    {
        let mutable err_1 = k_done.receive()
        if err_1 != nil {
            t.fatal(err_1)
        }
    }
    {
        let (_, _, mutable err_2) = client.send_request("keepalive@golang.org", true, nil)
        if err_2 != nil {
            t.fatalf("failed to send keepalive: %v", err_2)
        }
    }
    {
        let mutable err_3 = k_done.receive()
        if err_3 != nil {
            t.fatal(err_3)
        }
    }
}

export function test_mux_closed_channel(t: &testing::T) {
    let (client_pipe, server_pipe) = mem_pipe()
    let client = new_mux(client_pipe)
    defer server_pipe.close()
    defer client.close()
    let mutable k_done = Channel<Error>::new(1)
    concurrently { function() {
        let (mutable packet, mutable err) = server_pipe.read_packet()
        if err != nil {
            k_done.send(fmt::errorf("read packet: %w", err))
            return
        }
        if packet[0] != MSG_CHANNEL_OPEN {
            k_done.send(errors::new("expected chan open"))
            return
        }
        let open_msg: ChannelOpenMsg = ChannelOpenMsg {}
        {
            let mutable err_1 = unmarshal(packet, &open_msg)
            if err_1 != nil {
                k_done.send(fmt::errorf("unmarshal: %w", err_1))
                return
            }
        }
        err = server_pipe.write_packet(marshal(ChannelOpenConfirmMsg { peers_id: open_msg.peers_id, my_id: 0, my_window: 0, max_packet_size: CHANNEL_MAX_PACKET }))
        if err != nil {
            k_done.send(fmt::errorf("send: %w", err))
            return
        }
        err = server_pipe.write_packet(marshal(ChannelCloseMsg { peers_id: open_msg.peers_id }))
        if err != nil {
            k_done.send(fmt::errorf("send: %w", err))
            return
        }
        err = server_pipe.write_packet(marshal(ChannelRequestMsg { peers_id: open_msg.peers_id, request: "keepalive@openssh.com", want_reply: true, request_specific_data: ([byte])::with_length(0) }))
        if err != nil {
            k_done.send(fmt::errorf("send: %w", err))
            return
        }
        (packet, err) = server_pipe.read_packet()
        if err != nil {
            k_done.send(fmt::errorf("read packet: %w", err))
            return
        }
        if packet[0] != MSG_CHANNEL_CLOSE {
            k_done.send(errors::new("expected channel close"))
            return
        }
        (packet, err) = server_pipe.read_packet()
        if err != nil {
            k_done.send(fmt::errorf("read packet: %w", err))
            return
        }
        if packet[0] != MSG_CHANNEL_FAILURE {
            k_done.send(errors::new("expected channel failure"))
            return
        }
        k_done.send(nil)
        (packet, err) = server_pipe.read_packet()
        if err != nil {
            k_done.send(fmt::errorf("read packet: %w", err))
            return
        }
        if packet[0] != MSG_GLOBAL_REQUEST {
            k_done.send(errors::new("expected global request"))
            return
        }
        err = server_pipe.write_packet(marshal(GlobalRequestFailureMsg { data: ([byte])::with_length(0) }))
        if err != nil {
            k_done.send(fmt::errorf("failed to send failure msg: %w", err))
            return
        }
        close(k_done)
    }() }
    let (ch, mutable err_2) = client.open_channel_1("chan", nil)
    if err_2 != nil {
        t.fatalf("OpenChannel: %v", err_2)
    }
    defer ch.close()
    k_done.receive()
    {
        let (_, ok) = ch.incoming_requests.receive()
        if ok {
            t.fatalf("channel not closed")
        }
    }
    {
        let (_, _, mutable err_3) = client.send_request("keepalive@golang.org", true, nil)
        if err_3 != nil {
            t.fatalf("failed to send keepalive: %v", err_3)
        }
    }
    k_done.receive()
}

export function test_mux_global_request(t: &testing::T) {
    let mutable saw_peek: boolean = false
    let wg: sync::WaitGroup = sync::WaitGroup {}
    defer function() {
        wg.wait()
        if not saw_peek {
            t.errorf("never saw 'peek' request")
        }
    }()
    let (client_mux, server_mux) = mux_pair()
    defer server_mux.close()
    defer client_mux.close()
    wg.add(1)
    concurrently { function() {
        defer wg.done()
        for r in server_mux.incoming_requests {
            saw_peek = saw_peek or (r.type == "peek")
            if r.want_reply {
                let err = r.reply(r.type == "yes", (r.type as [byte]).extend(r.payload))
                if err != nil {
                    t.errorf("AckRequest: %v", err)
                }
            }
        }
    }() }
    let (_, _, mutable err_1) = client_mux.send_request("peek", false, nil)
    if err_1 != nil {
        t.errorf("SendRequest: %v", err_1)
    }
    let (ok, data, _tmp) = client_mux.send_request("yes", true, ("a" as [byte]))
    err_1 = _tmp
    if not ok or ((data as string) != "yesa") or (err_1 != nil) {
        t.errorf("SendRequest(\"yes\", true, \"a\"): %v %v %v", ok, data, err_1)
    }
    {
        let (ok_1, data_1, mutable err_2) = client_mux.send_request("yes", true, ("a" as [byte]))
        if not ok_1 or ((data_1 as string) != "yesa") or (err_2 != nil) {
            t.errorf("SendRequest(\"yes\", true, \"a\"): %v %v %v", ok_1, data_1, err_2)
        }
    }
    {
        let (ok_2, data_2, mutable err_3) = client_mux.send_request("no", true, ("a" as [byte]))
        if ok_2 or ((data_2 as string) != "noa") or (err_3 != nil) {
            t.errorf("SendRequest(\"no\", true, \"a\"): %v %v %v", ok_2, data_2, err_3)
        }
    }
}

export function test_mux_global_request_unblock(t: &testing::T) {
    let (client_mux, server_mux) = mux_pair()
    defer server_mux.close()
    defer client_mux.close()
    let mutable result = Channel<Error>::new(1)
    concurrently { function() {
        let (_, _, err) = client_mux.send_request("hello", true, nil)
        result.send(err)
    }() }
    server_mux.incoming_requests.receive()
    server_mux.conn.close()
    let err_1 = result.receive()
    if err_1 != io::eof {
        t.errorf("want EOF, got %v", io::eof)
    }
}

export function test_mux_channel_request_unblock(t: &testing::T) {
    let (a, b, conn_b) = channel_pair(t)
    defer a.close()
    defer b.close()
    defer conn_b.close()
    let mutable result = Channel<Error>::new(1)
    concurrently { function() {
        let (_, err) = a.send_request("hello", true, nil)
        result.send(err)
    }() }
    b.incoming_requests.receive()
    conn_b.conn.close()
    let err_1 = result.receive()
    if err_1 != io::eof {
        t.errorf("want EOF, got %v", err_1)
    }
}

export function test_mux_close_channel(t: &testing::T) {
    let (r, w, mux) = channel_pair(t)
    defer mux.close()
    defer r.close()
    defer w.close()
    let mutable result = Channel<Error>::new(1)
    concurrently { function() {
        let b: [byte; 1024] = ([byte; 1024])::zero()
        let (_, err) = r.read(b[..])
        result.send(err)
    }() }
    {
        let err_1 = w.close()
        if err_1 != nil {
            t.errorf("w.Close: %v", err_1)
        }
    }
    {
        let (_, err_2) = w.write(("hello" as [byte]))
        if err_2 != io::eof {
            t.errorf("got err %v, want io.EOF after Close", err_2)
        }
    }
    {
        let err_3 = result.receive()
        if err_3 != io::eof {
            t.errorf("got %v (%T), want io.EOF", err_3, err_3)
        }
    }
}

export function test_mux_close_write_channel(t: &testing::T) {
    let (r, w, mux) = channel_pair(t)
    defer mux.close()
    let mutable result = Channel<Error>::new(1)
    concurrently { function() {
        let b: [byte; 1024] = ([byte; 1024])::zero()
        let (_, err) = r.read(b[..])
        result.send(err)
    }() }
    {
        let err_1 = w.close_write()
        if err_1 != nil {
            t.errorf("w.CloseWrite: %v", err_1)
        }
    }
    {
        let (_, err_2) = w.write(("hello" as [byte]))
        if err_2 != io::eof {
            t.errorf("got err %v, want io.EOF after CloseWrite", err_2)
        }
    }
    {
        let err_3 = result.receive()
        if err_3 != io::eof {
            t.errorf("got %v (%T), want io.EOF", err_3, err_3)
        }
    }
}

export function test_mux_invalid_record(t: &testing::T) {
    let (a, b) = mux_pair()
    defer a.close()
    defer b.close()
    let mutable packet = ([byte])::with_length(1 + 4 + 4 + 1)
    packet[0] = MSG_CHANNEL_DATA
    marshal_uint32(packet[1..], 29348723)
    marshal_uint32(packet[5..], 1)
    packet[9] = 42
    a.conn.write_packet(packet)
    concurrently { a.send_request("hello", false, nil) }
    let (req, ok) = b.incoming_requests.receive()
    if ok {
        t.errorf("got request %#v after receiving invalid packet", req)
    }
}

export function test_zero_window_adjust(t: &testing::T) {
    let (a, b, mux) = channel_pair(t)
    defer a.close()
    defer b.close()
    defer mux.close()
    concurrently { function() {
        io::write_string(a, "hello")
        a.send_message(WindowAdjustMsg {})
        io::write_string(a, "world")
        a.close()
    }() }
    let want = "helloworld"
    let (c, _) = io::read_all(b)
    if (c as string) != want {
        t.errorf("got %q want %q", c, want)
    }
}

export function test_mux_max_packet_size(t: &testing::T) {
    let (a, b, mux) = channel_pair(t)
    defer a.close()
    defer b.close()
    defer mux.close()
    let large = ([byte])::with_length(a.max_remote_payload + 1)
    let mutable packet = ([byte])::with_length(1 + 4 + 4 + 1 + large.length())
    packet[0] = MSG_CHANNEL_DATA
    marshal_uint32(packet[1..], a.remote_id)
    marshal_uint32(packet[5..], (large.length() as uint32))
    packet[9] = 42
    {
        let err = a.mux.conn.write_packet(packet)
        if err != nil {
            t.errorf("could not send packet")
        }
    }
    let wg: sync::WaitGroup = sync::WaitGroup {}
    t.cleanup(wg.wait)
    wg.add(1)
    concurrently { function() {
        a.send_request("hello", false, nil)
        wg.done()
    }() }
    let (_, ok) = b.incoming_requests.receive()
    if ok {
        t.errorf("connection still alive after receiving large packet.")
    }
}

export function test_mux_channel_window_deferred_updates(t: &testing::T) {
    let (s, c, mux) = channel_pair(t)
    let c_transport = assert_as<&MemTransport>(mux.conn)
    defer s.close()
    defer c.close()
    defer mux.close()
    let wg: sync::WaitGroup = sync::WaitGroup {}
    t.cleanup(wg.wait)
    let data = ([byte])::with_length(1024)
    wg.add(1)
    concurrently { function() {
        defer wg.done()
        let (_, err) = s.write(data)
        if err != nil {
            t.errorf("Write: %v", err)
            return
        }
    }() }
    let c_writes_init = c_transport.get_write_count()
    let buf = ([byte])::with_length(1)
    {
        let mutable i = 0
        while i < data.length() {
            let (n, err_1) = c.read(buf)
            if (n != buf.length()) or (err_1 != nil) {
                t.fatalf("Read: %v, %v", n, err_1)
            }
            i += 1
        }
    }
    let c_writes = c_transport.get_write_count() - c_writes_init
    if c_writes > 30 {
        t.fatalf("reading 1 KiB from channel caused %v writes", c_writes)
    }
}

export function test_mux_channel_reject_removes_from_mux(t: &testing::T) {
    let (server_mux, client_mux) = mux_pair()
    defer server_mux.close()
    defer client_mux.close()
    let wg: sync::WaitGroup = sync::WaitGroup {}
    t.cleanup(wg.wait)
    wg.add(1)
    concurrently { function() {
        defer wg.done()
        let (new_ch, ok) = server_mux.incoming_channels.receive()
        if not ok {
            t.error("failed to accept channel")
            return
        }
        let ch = assert_as<&Channel_1>(new_ch)
        if server_mux.chan_list.get_chan(ch.local_id) == nil {
            t.errorf("channel %d is not in the chanList before Reject", ch.local_id)
        }
        {
            let err = ch.reject(PROHIBITED, "rejecting this channel")
            if err != nil {
                t.errorf("Reject failed: %v", err)
            }
        }
        if server_mux.chan_list.get_chan(ch.local_id) != nil {
            t.errorf("channel %d is still in the chanList after Reject", ch.local_id)
        }
    }() }
    let (_, _, err_1) = client_mux.open_channel("test_leak", nil)
    if err_1 == nil {
        t.fatal("expected an error (channel rejected), but got nil")
    }
    {
        let (_, ok_1) = try_as<&OpenChannelError>(err_1)
        if not ok_1 {
            t.errorf("expected *OpenChannelError, got: %T", err_1)
        }
    }
}

// Don't ship code with debug=true.
export function test_debug(t: &testing::T) {
    if DEBUG_MUX {
        t.error("mux debug switched on")
    }
    if DEBUG_HANDSHAKE {
        t.error("handshake debug switched on")
    }
    if DEBUG_TRANSPORT {
        t.error("transport debug switched on")
    }
}

export function test_mux_unexpected_global_responses_discarded(t: &testing::T) {
    let (client_pipe, server_pipe) = mem_pipe()
    let client = new_mux(client_pipe)
    defer server_pipe.close()
    defer client.close()
    let mutable done = Channel<Error>::new(1)
    concurrently { function() {
        for i in 0..<5 {
            let mutable err = server_pipe.write_packet(marshal(GlobalRequestSuccessMsg { data: ([byte]) { (i as byte) } }))
            if err != nil {
                done.send(fmt::errorf("send success msg %d: %w", i, err))
                return
            }
        }
        for i_1 in 0..<5 {
            let mutable err_1 = server_pipe.write_packet(marshal(GlobalRequestFailureMsg { data: ([byte]) { (i_1 as byte) } }))
            if err_1 != nil {
                done.send(fmt::errorf("send failure msg %d: %w", i_1, err_1))
                return
            }
        }
        let mutable err_2 = server_pipe.write_packet(marshal(GlobalRequestMsg { type: "keepalive@golang.org", want_reply: true, data: nil }))
        if err_2 != nil {
            done.send(fmt::errorf("send global request: %w", err_2))
            return
        }
        let (packet, _tmp) = server_pipe.read_packet()
        err_2 = _tmp
        if err_2 != nil {
            done.send(fmt::errorf("read packet: %w", err_2))
            return
        }
        let (decoded, _tmp_1) = decode(packet)
        err_2 = _tmp_1
        if err_2 != nil {
            done.send(fmt::errorf("decode: %w", err_2))
            return
        }
        when decoded is {
            &GlobalRequestSuccessMsg | &GlobalRequestFailureMsg => {
            }
            _ => {
                done.send(fmt::errorf("unexpected packet type: %T", decoded))
                return
            }
        }
        done.send(nil)
    }() }
    let (req, ok) = client.incoming_requests.receive()
    if not ok {
        t.fatal("incomingRequests channel closed unexpectedly")
    }
    if req.type != "keepalive@golang.org" {
        t.fatalf("unexpected request type: %s", req.type)
    }
    {
        let mutable err_3 = req.reply(true, nil)
        if err_3 != nil {
            t.fatalf("Reply: %v", err_3)
        }
    }
    {
        let mutable err_4 = done.receive()
        if err_4 != nil {
            t.fatal(err_4)
        }
    }
}

export function test_mux_concurrent_global_requests(t: &testing::T) {
    let (client_mux, server_mux) = mux_pair()
    defer server_mux.close()
    defer client_mux.close()
    const NUM_REQUESTS = 50
    let server_done = Channel<struct {}>::new()
    concurrently { function() {
        defer close(server_done)
        for r in server_mux.incoming_requests {
            if r.want_reply {
                let reply_data = ("reply:" as [byte]).extend(r.payload)
                r.reply(true, reply_data)
            }
        }
    }() }
    let client_wg: sync::WaitGroup = sync::WaitGroup {}
    client_wg.add(NUM_REQUESTS)
    let mutable err_ch = Channel<Error>::new(NUM_REQUESTS)
    for i in 0..<NUM_REQUESTS {
        concurrently { function(id: integer) {
                defer client_wg.done()
                let payload_str = fmt::sprintf("req-%d", id)
                let payload = (payload_str as [byte])
                let (ok, data, err) = client_mux.send_request("echo", true, payload)
                if err != nil {
                    err_ch.send(fmt::errorf("req %d error: %v", id, err))
                    return
                }
                if not ok {
                    err_ch.send(fmt::errorf("req %d failed (want success)", id))
                    return
                }
                let expected = "reply:" + payload_str
                if (data as string) != expected {
                    err_ch.send(fmt::errorf("req %d mismatch: got %q, want %q", id, (data as string), expected))
                }
            }(i) }
    }
    client_wg.wait()
    close(err_ch)
    for err_1 in err_ch {
        if err_1 != nil {
            t.fatal(err_1)
        }
    }
    client_mux.close()
    server_done.receive()
}

export function test_mux_global_response_dropped_when_idle(t: &testing::T) {
    let (client_pipe, server_pipe) = mem_pipe()
    let client_mux = new_mux(client_pipe)
    defer server_pipe.close()
    defer client_mux.close()
    let mutable err_ch = Channel<Error>::new(1)
    concurrently { function() {
        {
            let err = server_pipe.write_packet(marshal(GlobalRequestSuccessMsg { data: ("spurious" as [byte]) }))
            if err != nil {
                err_ch.send(fmt::errorf("send spurious: %w", err))
                return
            }
        }
        {
            let err_1 = server_pipe.write_packet(marshal(GlobalRequestMsg { type: "sync@example.com", want_reply: false }))
            if err_1 != nil {
                err_ch.send(fmt::errorf("send sync request: %w", err_1))
                return
            }
        }
        err_ch.send(nil)
    }() }
    {
        let err_2 = err_ch.receive()
        if err_2 != nil {
            t.fatal(err_2)
        }
    }
    let (req, ok) = client_mux.incoming_requests.receive()
    if not ok {
        t.fatal("incomingRequests closed unexpectedly")
    }
    if req.type != "sync@example.com" {
        t.fatalf("unexpected sync request type %q", req.type)
    }
    {
        let n = client_mux.global_responses.length()
        if n != 0 {
            t.fatalf("globalResponses buffer should be empty after idle drop, has %d entries", n)
        }
    }
}

export function test_mux_stale_response_drained(t: &testing::T) {
    let (mutable client_mux, server_mux) = mux_pair()
    defer server_mux.close()
    defer client_mux.close()
    client_mux.global_responses.send(&GlobalRequestSuccessMsg { data: ("stale" as [byte]) })
    let server_done = Channel<struct {}>::new()
    concurrently { function() {
        defer close(server_done)
        for req in server_mux.incoming_requests {
            if req.want_reply {
                req.reply(true, ("reply:" as [byte]).extend(req.payload))
            }
        }
    }() }
    let (ok, data, err) = client_mux.send_request("test", true, ("hello" as [byte]))
    if err != nil {
        t.fatalf("request failed: %v", err)
    }
    if not ok {
        t.fatal("expected success response")
    }
    if (data as string) != "reply:hello" {
        t.fatalf("got %q, want %q (drain did not remove stale response)", data, "reply:hello")
    }
    client_mux.close()
    server_done.receive()
}

export function test_mux_global_response_accepted_while_pending(t: &testing::T) {
    let (client_mux, server_mux) = mux_pair()
    defer server_mux.close()
    defer client_mux.close()
    let server_done = Channel<struct {}>::new()
    concurrently { function() {
        defer close(server_done)
        for req in server_mux.incoming_requests {
            if req.want_reply {
                req.reply(true, ("pong" as [byte]))
            }
        }
    }() }
    let (ok, data, err) = client_mux.send_request("ping", true, nil)
    if err != nil {
        t.fatalf("SendRequest: %v", err)
    }
    if not ok or ((data as string) != "pong") {
        t.fatalf("unexpected response: ok=%v data=%q", ok, data)
    }
    client_mux.close()
    server_done.receive()
}

export function test_channel_unexpected_responses_discarded(t: &testing::T) {
    let (client_mux, server_mux) = mux_pair()
    defer server_mux.close()
    defer client_mux.close()
    let mutable server_res = Channel<&Channel_1>::new(1)
    concurrently { function() {
        let (new_ch, ok) = server_mux.incoming_channels.receive()
        if not ok {
            close(server_res)
            return
        }
        let (c, _, err) = new_ch.accept()
        if err != nil {
            close(server_res)
            return
        }
        server_res.send(assert_as<&Channel_1>(c))
    }() }
    let (client_ch, mutable err_1) = client_mux.open_channel_1("chan", nil)
    if err_1 != nil {
        t.fatalf("openChannel: %v", err_1)
    }
    let server_ch = server_res.receive()
    if server_ch == nil {
        t.fatal("server did not accept channel")
    }
    const SPAM = CHAN_SIZE * 4
    let mutable done = Channel<Error>::new(1)
    concurrently { function() {
        for i in 0..<SPAM {
            {
                let err_2 = server_ch.ack_request((i % 2) == 0)
                if err_2 != nil {
                    done.send(fmt::errorf("ackRequest %d: %w", i, err_2))
                    return
                }
            }
        }
        {
            let (_, err_3) = server_ch.send_request("sync", false, nil)
            if err_3 != nil {
                done.send(fmt::errorf("send sync request: %w", err_3))
                return
            }
        }
        for req in server_ch.incoming_requests {
            if req.want_reply {
                {
                    let err_4 = req.reply(true, ("reply:" as [byte]).extend(req.payload))
                    if err_4 != nil {
                        done.send(fmt::errorf("reply: %w", err_4))
                        return
                    }
                }
            }
        }
        done.send(nil)
    }() }
    let (req_1, mutable ok_1) = client_ch.incoming_requests.receive()
    if not ok_1 {
        t.fatal("channel closed before sync request")
    }
    if req_1.type != "sync" {
        t.fatalf("unexpected sync request type %q", req_1.type)
    }
    (ok_1, err_1) = client_ch.send_request("ping", true, ("hello" as [byte]))
    if err_1 != nil {
        t.fatalf("SendRequest: %v", err_1)
    }
    if not ok_1 {
        t.fatal("expected success reply")
    }
    client_ch.close()
    server_ch.close()
    {
        let mutable err_5 = done.receive()
        if err_5 != nil {
            if not errors::is(err_5, io::eof) {
                t.fatal(err_5)
            }
        }
    }
}

export function test_channel_undecided_outbound_drops_traffic(t: &testing::T) {
    let (a, b) = mem_pipe()
    defer a.close()
    defer b.close()
    concurrently { function() {
        loop {
            {
                let (_, err) = b.read_packet()
                if err != nil {
                    return
                }
            }
        }
    }() }
    let m = new_mux(a)
    let ch = m.new_channel("session", CHANNEL_OUTBOUND, nil)
    if ch.decided {
        t.fatal("freshly opened outbound channel should not be decided")
    }
    let req_packet = marshal(ChannelRequestMsg { peers_id: ch.local_id, request: "x" })
    for _ in 0..<CHAN_SIZE * 4 {
        {
            let err_1 = ch.handle_packet(req_packet)
            if err_1 != nil {
                t.fatalf("handlePacket(channelRequest): %v", err_1)
            }
        }
    }
    {
        let n = ch.incoming_requests.length()
        if n != 0 {
            t.fatalf("incomingRequests should be empty, has %d entries", n)
        }
    }
    {
        let err_2 = ch.handle_packet(marshal(ChannelCloseMsg { peers_id: ch.local_id }))
        if err_2 != nil {
            t.fatalf("handlePacket(channelClose): %v", err_2)
        }
    }
    if m.chan_list.get_chan(ch.local_id) != ch {
        t.fatal("premature close removed the channel from the chanList")
    }
    let confirm = marshal(ChannelOpenConfirmMsg { peers_id: ch.local_id, my_id: 42, my_window: 1 << 20, max_packet_size: 1 << 15 })
    {
        let err_3 = ch.handle_packet(confirm)
        if err_3 != nil {
            t.fatalf("handlePacket(openConfirm): %v", err_3)
        }
    }
    if not ch.decided {
        t.fatal("channel not decided after open confirmation")
    }
    {
        let (_, ok) = try_as<&ChannelOpenConfirmMsg>((ch.msg.receive()))
        if not ok {
            t.fatal("open confirmation was not delivered on ch.msg")
        }
    }
}

export function test_channel_undecided_inbound_drops_requests(t: &testing::T) {
    let (server_mux, client_mux) = mux_pair()
    defer server_mux.close()
    defer client_mux.close()
    concurrently { discard_requests(server_mux.incoming_requests) }
    let ch = client_mux.new_channel("chan", CHANNEL_OUTBOUND, nil)
    {
        let err = client_mux.send_message(ChannelOpenMsg { chan_type: "chan", peers_window: ch.my_window, max_packet_size: CHANNEL_MAX_PACKET, peers_id: ch.local_id })
        if err != nil {
            t.fatalf("send open: %v", err)
        }
    }
    for _ in 0..<CHAN_SIZE * 4 {
        {
            let err_1 = client_mux.send_message(ChannelRequestMsg { peers_id: 0, request: "x" })
            if err_1 != nil {
                break
            }
        }
    }
    client_mux.close()
    server_mux.wait()
}

export function test_channel_rejected_inbound_drops_traffic(t: &testing::T) {
    let (a, b) = mem_pipe()
    defer a.close()
    defer b.close()
    concurrently { function() {
        loop {
            {
                let (_, err) = b.read_packet()
                if err != nil {
                    return
                }
            }
        }
    }() }
    let m = new_mux(a)
    let mutable ch = m.new_channel("session", CHANNEL_INBOUND, nil)
    ch.remote_id = 42
    {
        let err_1 = ch.reject(CONNECTION_FAILED, "no thanks")
        if err_1 != nil {
            t.fatalf("Reject: %v", err_1)
        }
    }
    if not ch.decided {
        t.fatal("a rejected channel should be decided")
    }
    if ch.established.load() {
        t.fatal("a rejected channel should not be established")
    }
    let req_packet = marshal(ChannelRequestMsg { peers_id: ch.local_id, request: "x" })
    for _ in 0..<CHAN_SIZE * 4 {
        {
            let err_2 = ch.handle_packet(req_packet)
            if err_2 != nil {
                t.fatalf("handlePacket(channelRequest): %v", err_2)
            }
        }
    }
    {
        let n = ch.incoming_requests.length()
        if n != 0 {
            t.fatalf("incomingRequests should be empty, has %d entries", n)
        }
    }
}

export function test_channel_bogus_message_tears_down_mux(t: &testing::T) {
    let (client_mux, server_mux) = mux_pair()
    defer server_mux.close()
    defer client_mux.close()
    let mutable server_res = Channel<&Channel_1>::new(1)
    concurrently { function() {
        let (new_ch, ok) = server_mux.incoming_channels.receive()
        if not ok {
            close(server_res)
            return
        }
        let (c, _, err) = new_ch.accept()
        if err != nil {
            close(server_res)
            return
        }
        server_res.send(assert_as<&Channel_1>(c))
    }() }
    {
        let (_, err_1) = client_mux.open_channel_1("chan", nil)
        if err_1 != nil {
            t.fatalf("openChannel: %v", err_1)
        }
    }
    let server_ch = server_res.receive()
    if server_ch == nil {
        t.fatal("server did not accept channel")
    }
    let id = server_ch.remote_id
    let mutable packet = ([byte]) { MSG_SERVICE_REQUEST, 0, 0, 0, 0 }
    binary::big_endian.put_uint32(packet[1..], id)
    packet = packet.extend(([byte])::with_length(id))
    {
        let err_2 = server_mux.conn.write_packet(packet)
        if err_2 != nil {
            t.fatalf("writePacket: %v", err_2)
        }
    }
    {
        let err_3 = client_mux.wait()
        if (err_3 == nil) or not strings::contains(err_3.error(), "unexpected message type") {
            t.fatalf("mux error = %v, want unexpected message type", err_3)
        }
    }
}

export function test_channel_close_idempotent(t: &testing::T) {
    let (a, b) = mem_pipe()
    defer a.close()
    defer b.close()
    let m = new_mux(a)
    let ch = m.new_channel("session", CHANNEL_OUTBOUND, nil)
    ch.close_1()
    ch.close_1()
}

export function test_new_channel_fully_initialized_when_published(t: &testing::T) {
    let (a, b) = mem_pipe()
    defer a.close()
    defer b.close()
    let m = new_mux(a)
    const CHANNELS = 100
    let stop = Channel<struct {}>::new()
    let reader_done = Channel<struct {}>::new()
    concurrently { function() {
        defer close(reader_done)
        loop {
            wait race {
                stop.receive() => {
                    return
                }
                _ => {
                }
            }
            {
                let mutable id = (0 as uint32)
                while id < CHANNELS {
                    let ch = m.chan_list.get_chan(id)
                    if ch == nil {
                        id += 1
                        continue
                    }
                    {
                        let got = ch.local_id
                        if got != id {
                            t.errorf("channel registered under id %d has localId %d", id, got)
                            return
                        }
                    }
                    id += 1
                }
            }
        }
    }() }
    for _ in 0..<CHANNELS {
        let ch_1 = m.new_channel("session", CHANNEL_OUTBOUND, nil)
        if m.chan_list.get_chan(ch_1.local_id) != ch_1 {
            t.fatalf("channel %d not registered under its localId", ch_1.local_id)
        }
    }
    close(stop)
    reader_done.receive()
}

export function test_channel_concurrent_requests(t: &testing::T) {
    let (writer, reader, mux) = channel_pair(t)
    defer writer.close()
    defer reader.close()
    defer mux.close()
    let server_done = Channel<struct {}>::new()
    concurrently { function() {
        defer close(server_done)
        for req in writer.incoming_requests {
            if req.want_reply {
                req.reply(true, ("reply:" as [byte]).extend(req.payload))
            }
        }
    }() }
    const NUM_REQUESTS = 50
    let wg: sync::WaitGroup = sync::WaitGroup {}
    wg.add(NUM_REQUESTS)
    let mutable err_ch = Channel<Error>::new(NUM_REQUESTS)
    {
        let mutable i = 0
        while i < NUM_REQUESTS {
            concurrently { function(id: integer) {
                    defer wg.done()
                    let payload = (fmt::sprintf("req-%d", id) as [byte])
                    let (ok, err) = reader.send_request("echo", true, payload)
                    if err != nil {
                        err_ch.send(fmt::errorf("req %d: %v", id, err))
                        return
                    }
                    if not ok {
                        err_ch.send(fmt::errorf("req %d: expected success", id))
                    }
                }(i) }
            i += 1
        }
    }
    wg.wait()
    close(err_ch)
    for err_1 in err_ch {
        if err_1 != nil {
            t.fatal(err_1)
        }
    }
    reader.close()
    writer.close()
    server_done.receive()
}

export function test_channel_response_dropped_when_idle(t: &testing::T) {
    let (writer, reader, mux) = channel_pair(t)
    defer writer.close()
    defer reader.close()
    defer mux.close()
    let mutable err_ch = Channel<Error>::new(1)
    concurrently { function() {
        {
            let err = writer.ack_request(true)
            if err != nil {
                err_ch.send(err)
                return
            }
        }
        {
            let (_, err_1) = writer.send_request("sync", false, nil)
            if err_1 != nil {
                err_ch.send(err_1)
                return
            }
        }
        err_ch.send(nil)
    }() }
    let req = reader.incoming_requests.receive()
    if req.type != "sync" {
        t.fatalf("unexpected request type %q", req.type)
    }
    {
        let n = reader.msg.length()
        if n != 0 {
            t.fatalf("ch.msg should be empty after idle drop, has %d entries", n)
        }
    }
    {
        let err_2 = err_ch.receive()
        if err_2 != nil {
            t.fatal(err_2)
        }
    }
}

export function test_channel_stale_response_drained(t: &testing::T) {
    let (writer, mutable reader, mux) = channel_pair(t)
    defer writer.close()
    defer reader.close()
    defer mux.close()
    reader.msg.send(&ChannelRequestSuccessMsg { peers_id: reader.remote_id })
    let server_done = Channel<struct {}>::new()
    concurrently { function() {
        defer close(server_done)
        for req in writer.incoming_requests {
            if req.want_reply {
                req.reply(false, ("nack:" as [byte]).extend(req.payload))
            }
        }
    }() }
    let (ok, err) = reader.send_request("test", true, ("hello" as [byte]))
    if err != nil {
        t.fatalf("SendRequest: %v", err)
    }
    if ok {
        t.fatal("got stale success response; drain did not remove it")
    }
    reader.close()
    writer.close()
    server_done.receive()
}

export function test_channel_response_accepted_while_pending(t: &testing::T) {
    let (writer, reader, mux) = channel_pair(t)
    defer writer.close()
    defer reader.close()
    defer mux.close()
    let server_done = Channel<struct {}>::new()
    concurrently { function() {
        defer close(server_done)
        for req in writer.incoming_requests {
            if req.want_reply {
                req.reply(true, nil)
            }
        }
    }() }
    let (ok, err) = reader.send_request("ping", true, nil)
    if err != nil {
        t.fatalf("SendRequest: %v", err)
    }
    if not ok {
        t.fatal("expected success")
    }
    reader.close()
    writer.close()
    server_done.receive()
}

export function test_channel_send_request_after_close_no_spinloop(t: &testing::T) {
    let (writer, reader, mux) = channel_pair(t)
    defer writer.close()
    defer mux.close()
    {
        let err = reader.close()
        if err != nil {
            t.fatalf("Close: %v", err)
        }
    }
    loop {
        wait race {
            let (_, ok) = reader.msg.receive() => {
                if not ok {
                    jump 'closed
                }
            }
            time::after(2 * time::SECOND).receive() => {
                t.fatal("reader.msg was not closed")
            }
        }
    }
    label 'closed:
    let mutable done = Channel<Error>::new(1)
    concurrently { function() {
        let (_, err_1) = reader.send_request("ping", true, nil)
        done.send(err_1)
    }() }
    wait race {
        let err_2 = done.receive() => {
            if not errors::is(err_2, io::eof) {
                t.fatalf("SendRequest after close: got %v, want io.EOF", err_2)
            }
        }
        time::after(2 * time::SECOND).receive() => {
            t.fatal("SendRequest spinloop on closed ch.msg")
        }
    }
}

export function test_mux_send_request_after_close_no_spinloop(t: &testing::T) {
    let (a, b) = mux_pair()
    defer a.close()
    {
        let err = b.close()
        if err != nil {
            t.fatalf("Close: %v", err)
        }
    }
    loop {
        wait race {
            let (_, ok) = b.global_responses.receive() => {
                if not ok {
                    jump 'closed
                }
            }
            time::after(2 * time::SECOND).receive() => {
                t.fatal("globalResponses was not closed")
            }
        }
    }
    label 'closed:
    let mutable done = Channel<Error>::new(1)
    concurrently { function() {
        let (_, _, err_1) = b.send_request("ping", true, nil)
        done.send(err_1)
    }() }
    wait race {
        let err_2 = done.receive() => {
            if err_2 == nil {
                t.fatal("SendRequest after close: got nil error")
            }
        }
        time::after(2 * time::SECOND).receive() => {
            t.fatal("SendRequest spinloop on closed globalResponses")
        }
    }
}
