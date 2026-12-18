// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module agent

import encoding.binary
import errors
import fmt
import io
import net
import strings
import sync
import sync.atomic
import testing
import time

export function test_pipeline_parallel_signs(t: &testing::T) {
    let (c1, c2, err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let keyring = new_keyring()
    {
        let err_1 = keyring.add(AddedKey { private_key: test_private_keys["rsa"] })
        if err_1 != nil {
            t.fatal(err_1)
        }
    }
    concurrently { serve_agent(keyring, c2) }
    let client = new_client(c1)
    let pub_key = test_public_keys["rsa"]
    const N = 64
    let wg: sync::WaitGroup = sync::WaitGroup {}
    let mutable err_ch = Channel<Error>::new(N)
    for i in 0..<N {
        wg.go(function() {
            let data = ([byte]) { (i as byte), ((i >> 8) as byte) }
            let (sig, err_2) = client.sign(pub_key, data)
            if err_2 != nil {
                err_ch.send(err_2)
                return
            }
            {
                let err_3 = pub_key.verify(data, sig)
                if err_3 != nil {
                    err_ch.send(err_3)
                }
            }
        })
    }
    wg.wait()
    close(err_ch)
    for err_4 in err_ch {
        t.error(err_4)
    }
}

export function test_pipeline_backpressure(t: &testing::T) {
    let (c1, c2, err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    const TOTAL = PIPELINE_MAX_IN_FLIGHT + 8
    let reqs_read: int64 = 0
    let mutable gate = Channel<struct {}>::new(TOTAL)
    let mutable pending = Channel<struct {}>::new(TOTAL + PIPELINE_MAX_IN_FLIGHT)
    let reader_done = Channel<struct {}>::new()
    let responder_done = Channel<struct {}>::new()
    concurrently { function() {
        defer close(reader_done)
        defer close(pending)
        loop {
            let size_buf: [byte; 4] = ([byte; 4])::zero()
            {
                let (_, err_1) = io::read_full(c2, size_buf[..])
                if err_1 != nil {
                    return
                }
            }
            let size = binary::big_endian.uint32(size_buf[..])
            let req = ([byte])::with_length(size)
            {
                let (_, err_2) = io::read_full(c2, req)
                if err_2 != nil {
                    return
                }
            }
            atomic::add_int64(&reqs_read, 1)
            pending.send(struct {} {})
        }
    }() }
    concurrently { function() {
        defer close(responder_done)
        for _ in pending {
            gate.receive()
            let mutable out: [byte; 5] = ([byte; 5])::zero()
            binary::big_endian.put_uint32(out[..<4], 1)
            out[4] = AGENT_SUCCESS
            {
                let (_, err_3) = c2.write(out[..])
                if err_3 != nil {
                    return
                }
            }
        }
    }() }
    defer function() {
        c1.close()
        c2.close()
        reader_done.receive()
        responder_done.receive()
    }()
    let client = new_client(c1)
    let wg: sync::WaitGroup = sync::WaitGroup {}
    let mutable errs = Channel<Error>::new(TOTAL)
    for _ in 0..<TOTAL {
        wg.go(function() {
            {
                let err_4 = client.remove_all()
                if err_4 != nil {
                    errs.send(err_4)
                }
            }
        })
    }
    let deadline = time::now().add(2 * time::SECOND)
    while time::now().before(deadline) {
        if atomic::load_int64(&reqs_read) >= PIPELINE_MAX_IN_FLIGHT {
            break
        }
        time::sleep(5 * time::MILLISECOND)
    }
    {
        let got = atomic::load_int64(&reqs_read)
        if got != PIPELINE_MAX_IN_FLIGHT {
            t.errorf("requests in flight before any response: got %d, want %d", got, PIPELINE_MAX_IN_FLIGHT)
        }
    }
    for _ in 0..<TOTAL {
        gate.send(struct {} {})
    }
    wg.wait()
    close(errs)
    for err_5 in errs {
        t.error(err_5)
    }
    {
        let got_1 = atomic::load_int64(&reqs_read)
        if got_1 != TOTAL {
            t.errorf("total requests received: got %d, want %d", got_1, TOTAL)
        }
    }
}

export function test_pipeline_conn_close_fails_in_flight(t: &testing::T) {
    let (c1, c2, err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    let server_exit = Channel<struct {}>::new()
    concurrently { function() {
        defer close(server_exit)
        let buf = ([byte])::with_length(4096)
        loop {
            {
                let (_, err_1) = c2.read(buf)
                if err_1 != nil {
                    return
                }
            }
        }
    }() }
    let client = new_client(c1)
    const N = 8
    let wg: sync::WaitGroup = sync::WaitGroup {}
    let mutable errs = Channel<Error>::new(N)
    for _ in 0..<N {
        wg.go(function() {
            errs.send(client.remove_all())
        })
    }
    time::sleep(50 * time::MILLISECOND)
    c1.close()
    c2.close()
    let done_ch = Channel<struct {}>::new()
    concurrently { function() {
        wg.wait()
        close(done_ch)
    }() }
    wait race {
        done_ch.receive() => {
        }
        time::after(5 * time::SECOND).receive() => {
            t.fatal("pipelined callers did not complete after conn close")
        }
    }
    close(errs)
    for err_2 in errs {
        if err_2 == nil {
            t.error("expected error after conn close, got nil")
        }
    }
    let mutable err_ch = Channel<Error>::new(1)
    concurrently { function() {
        err_ch.send(client.remove_all())
    }() }
    wait race {
        let err_3 = err_ch.receive() => {
            if err_3 == nil {
                t.error("expected error on post-close call, got nil")
            }
        }
        time::after(2 * time::SECOND).receive() => {
            t.fatal("post-close call hung")
        }
    }
    server_exit.receive()
}

// readWriter exposes only io.Reader and io.Writer, hiding any Close
// method on the wrapped value so NewClient cannot take the pipelined
// path.
struct ReadWriter {
    export io::Reader,
    export io::Writer,
}

export function test_new_client_serial_fallback(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let keyring = new_keyring()
    {
        let mutable err_1 = keyring.add(AddedKey { private_key: test_private_keys["rsa"] })
        if err_1 != nil {
            t.fatal(err_1)
        }
    }
    concurrently { serve_agent(keyring, c2) }
    let rw = ReadWriter { Reader: c1, Writer: c1 }
    let ag = new_client(rw)
    let (ci, ok) = try_as<&Client>(ag)
    if not ok {
        t.fatalf("NewClient: got %T, want *client", ag)
    }
    if ci.pipeline != nil {
        t.error("NewClient with non-Closer rw: pipeline must be nil")
    }
    if ci.conn == nil {
        t.error("NewClient with non-Closer rw: conn must be set")
    }
    let (keys, _tmp) = ag.list()
    err = _tmp
    if err != nil {
        t.fatalf("List: %v", err)
    }
    if keys.length() != 1 {
        t.errorf("List: got %d keys, want 1", keys.length())
    }
}

export function test_serial_fallback_parallel_signs(t: &testing::T) {
    let (c1, c2, err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let keyring = new_keyring()
    {
        let err_1 = keyring.add(AddedKey { private_key: test_private_keys["rsa"] })
        if err_1 != nil {
            t.fatal(err_1)
        }
    }
    concurrently { serve_agent(keyring, c2) }
    let rw = ReadWriter { Reader: c1, Writer: c1 }
    let ag = new_client(rw)
    {
        let (ci, ok) = try_as<&Client>(ag)
        if not ok {
            t.fatalf("NewClient: got %T, want *client", ag)
        } else if ci.pipeline != nil {
            t.fatal("pipeline must be nil for non-Closer rw")
        }
    }
    let pub_key = test_public_keys["rsa"]
    const N = 64
    let wg: sync::WaitGroup = sync::WaitGroup {}
    let mutable err_ch = Channel<Error>::new(N)
    for i in 0..<N {
        wg.go(function() {
            let data = ([byte]) { (i as byte), ((i >> 8) as byte) }
            let (sig, err_2) = ag.sign(pub_key, data)
            if err_2 != nil {
                err_ch.send(err_2)
                return
            }
            {
                let err_3 = pub_key.verify(data, sig)
                if err_3 != nil {
                    err_ch.send(err_3)
                }
            }
        })
    }
    wg.wait()
    close(err_ch)
    for err_4 in err_ch {
        t.error(err_4)
    }
}

// writeFailConn wraps a net.Conn and forces Write to return an error when
// the fail flag is set. Close delegates to the underlying conn so the test
// can observe whether the pipeline closed it.
struct WriteFailConn {
    export Conn: net::Conn,
    fail: atomic::Bool,
}

export function (recv_target: WriteFailConn).close() -> Error {
    return recv_target.Conn.close()
}

export function (recv_target: WriteFailConn).local_addr() -> net::Addr {
    return recv_target.Conn.local_addr()
}

export function (recv_target: WriteFailConn).read(b: [byte]) -> (integer, Error) {
    return recv_target.Conn.read(b)
}

export function (recv_target: WriteFailConn).remote_addr() -> net::Addr {
    return recv_target.Conn.remote_addr()
}

export function (recv_target: WriteFailConn).set_deadline(t: time::Time) -> Error {
    return recv_target.Conn.set_deadline(t)
}

export function (recv_target: WriteFailConn).set_read_deadline(t: time::Time) -> Error {
    return recv_target.Conn.set_read_deadline(t)
}

export function (recv_target: WriteFailConn).set_write_deadline(t: time::Time) -> Error {
    return recv_target.Conn.set_write_deadline(t)
}

export function (c: &WriteFailConn).write(p: [byte]) -> (integer, Error) {
    if c.fail.load() {
        return (0, errors::new("synthetic write failure"))
    }
    return c.Conn.write(p)
}

export function test_pipeline_write_error_closes_conn(t: &testing::T) {
    let (c1, c2, err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c2.close()
    let server_exit = Channel<struct {}>::new()
    concurrently { function() {
        defer close(server_exit)
        io::copy(io::discard, c2)
    }() }
    let wrapper = &WriteFailConn { Conn: c1 }
    wrapper.fail.store(true)
    let client = new_client(wrapper)
    let mutable err_ch = Channel<Error>::new(1)
    concurrently { function() {
        err_ch.send(client.remove_all())
    }() }
    wait race {
        let err_1 = err_ch.receive() => {
            if err_1 == nil {
                t.fatal("expected error on forced write failure, got nil")
            }
            if not strings::contains(err_1.error(), "synthetic write failure") {
                t.errorf("got %q, want error containing %q", err_1, "synthetic write failure")
            }
        }
        time::after(2 * time::SECOND).receive() => {
            t.fatal("RemoveAll hung after write failure")
        }
    }
    wait race {
        server_exit.receive() => {
        }
        time::after(2 * time::SECOND).receive() => {
            t.fatal("connection was not closed after write failure")
        }
    }
    let mutable err_ch2 = Channel<Error>::new(1)
    concurrently { function() {
        err_ch2.send(client.remove_all())
    }() }
    wait race {
        let err_2 = err_ch2.receive() => {
            if err_2 == nil {
                t.error("expected error on post-shutdown call, got nil")
            }
        }
        time::after(2 * time::SECOND).receive() => {
            t.fatal("post-shutdown call hung")
        }
    }
}

export function test_pipeline_response_too_large(t: &testing::T) {
    let (c1, c2, err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let server_done = Channel<struct {}>::new()
    concurrently { function() {
        defer close(server_done)
        let size_buf: [byte; 4] = ([byte; 4])::zero()
        {
            let (_, err_1) = io::read_full(c2, size_buf[..])
            if err_1 != nil {
                return
            }
        }
        let size = binary::big_endian.uint32(size_buf[..])
        {
            let (_, err_2) = io::copy_n(io::discard, c2, (size as int64))
            if err_2 != nil {
                return
            }
        }
        let out: [byte; 4] = ([byte; 4])::zero()
        binary::big_endian.put_uint32(out[..], MAX_AGENT_RESPONSE_BYTES + 1)
        c2.write(out[..])
    }() }
    let client = new_client(c1)
    let mutable err_ch = Channel<Error>::new(1)
    concurrently { function() {
        err_ch.send(client.remove_all())
    }() }
    wait race {
        let err_3 = err_ch.receive() => {
            if err_3 == nil {
                t.fatal("expected error, got nil")
            }
            if not strings::contains(err_3.error(), "response too large") {
                t.errorf("got %q, want error containing %q", err_3, "response too large")
            }
        }
        time::after(2 * time::SECOND).receive() => {
            t.fatal("call hung")
        }
    }
    let mutable err_ch2 = Channel<Error>::new(1)
    concurrently { function() {
        err_ch2.send(client.remove_all())
    }() }
    wait race {
        let err_4 = err_ch2.receive() => {
            if err_4 == nil {
                t.error("expected error on post-shutdown call, got nil")
            }
        }
        time::after(2 * time::SECOND).receive() => {
            t.fatal("post-shutdown call hung")
        }
    }
    server_done.receive()
}

export function test_pipeline_shutdown_with_blocked_writer(t: &testing::T) {
    let (c1, c2, err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    let reqs_read: int64 = 0
    let server_exit = Channel<struct {}>::new()
    concurrently { function() {
        defer close(server_exit)
        loop {
            let size_buf: [byte; 4] = ([byte; 4])::zero()
            {
                let (_, err_1) = io::read_full(c2, size_buf[..])
                if err_1 != nil {
                    return
                }
            }
            let size = binary::big_endian.uint32(size_buf[..])
            {
                let (_, err_2) = io::copy_n(io::discard, c2, (size as int64))
                if err_2 != nil {
                    return
                }
            }
            atomic::add_int64(&reqs_read, 1)
        }
    }() }
    let client = new_client(c1)
    const TOTAL = PIPELINE_MAX_IN_FLIGHT + 4
    let wg: sync::WaitGroup = sync::WaitGroup {}
    let mutable errs = Channel<Error>::new(TOTAL)
    for _ in 0..<TOTAL {
        wg.go(function() {
            errs.send(client.remove_all())
        })
    }
    let deadline = time::now().add(2 * time::SECOND)
    while time::now().before(deadline) {
        if atomic::load_int64(&reqs_read) >= PIPELINE_MAX_IN_FLIGHT {
            break
        }
        time::sleep(5 * time::MILLISECOND)
    }
    {
        let got = atomic::load_int64(&reqs_read)
        if got < PIPELINE_MAX_IN_FLIGHT {
            t.fatalf("requests on wire: got %d, want >= %d", got, PIPELINE_MAX_IN_FLIGHT)
        }
    }
    time::sleep(50 * time::MILLISECOND)
    c2.close()
    let done_ch = Channel<struct {}>::new()
    concurrently { function() {
        wg.wait()
        close(done_ch)
    }() }
    wait race {
        done_ch.receive() => {
        }
        time::after(5 * time::SECOND).receive() => {
            t.fatal("blocked callers did not complete after shutdown")
        }
    }
    close(errs)
    for err_3 in errs {
        if err_3 == nil {
            t.error("expected error after shutdown, got nil")
        }
    }
    server_exit.receive()
}

// multiDeviceAgent simulates an ssh-agent backed by numDevices signing
// devices, each of which takes latency to process a request. Incoming
// requests are round-robin dispatched to devices, and responses are
// serialized back to the wire in request order as the protocol requires.
//
// The simulation does not emit a semantically meaningful reply; it just
// writes a 1-byte SSH_AGENT_SUCCESS after the simulated latency has
// elapsed. This is enough to exercise callRaw/simpleCall (RemoveAll).
function multi_device_agent(t: testing::TB, conn: io::ReadWriteCloser, num_devices: integer, latency: time::Duration) -> Channel<struct {}> {
    t.helper()
    struct Job {
        ready: Channel<struct {}>,
    }
    let mutable devices = ([Channel<Job>])::with_length(num_devices)
    let devices_wg: sync::WaitGroup = sync::WaitGroup {}
    for i in 0..<num_devices {
        devices[i] = Channel<Job>::new(1024)
        let ch = devices[i]
        devices_wg.go(function() {
            for j in ch {
                time::sleep(latency)
                close(j.ready)
            }
        })
    }
    let mutable order_ch = Channel<Channel<struct {}>>::new(1024)
    let responder_done = Channel<struct {}>::new()
    concurrently { function() {
        defer close(responder_done)
        for ready in order_ch {
            ready.receive()
            let mutable out: [byte; 5] = ([byte; 5])::zero()
            binary::big_endian.put_uint32(out[..<4], 1)
            out[4] = AGENT_SUCCESS
            {
                let (_, err) = conn.write(out[..])
                if err != nil {
                    return
                }
            }
        }
    }() }
    let finished = Channel<struct {}>::new()
    concurrently { function() {
        defer close(finished)
        defer function() {
            close(order_ch)
            responder_done.receive()
            for d in devices {
                close(d)
            }
            devices_wg.wait()
        }()
        let mutable next = 0
        loop {
            let size_buf: [byte; 4] = ([byte; 4])::zero()
            {
                let (_, err_1) = io::read_full(conn, size_buf[..])
                if err_1 != nil {
                    return
                }
            }
            let size = binary::big_endian.uint32(size_buf[..])
            {
                let (_, err_2) = io::copy_n(io::discard, conn, (size as int64))
                if err_2 != nil {
                    return
                }
            }
            let ready_1 = Channel<struct {}>::new()
            devices[next % num_devices].send(Job { ready: ready_1 })
            next += 1
            order_ch.send(ready_1)
        }
    }() }
    return finished
}

// BenchmarkPipelineMultiDevice measures throughput of the pipelined
// agent client against a simulated multi-device agent, varying the
// number of backend devices.
//
// Setup: each simulated signing device takes 2ms per request. The
// protocol serializes responses in request order, but pipelining lets
// the client keep multiple devices busy concurrently; throughput
// should scale roughly linearly with numDevices up to the pipeline
// depth (pipelineMaxInFlight).
//
// Run with: go test -benchmem -bench BenchmarkPipelineMultiDevice -benchtime=2s ./ssh/agent/
export function benchmark_pipeline_multi_device(b: &testing::B) {
    const DEVICE_LATENCY = 2 * time::MILLISECOND
    const PARALLELISM = 32
    for num_devices in ([integer]) { 1, 2, 4, 8, 16 } {
        b.run(fmt::sprintf("Devices=%d", num_devices), function(b_1: &testing::B) {
            let (c1, c2, err) = net_pipe()
            if err != nil {
                b_1.fatalf("netPipe: %v", err)
            }
            let server_done = multi_device_agent(b_1, c2, num_devices, DEVICE_LATENCY)
            let client = new_client(c1)
            b_1.reset_timer()
            b_1.set_parallelism(PARALLELISM)
            b_1.run_parallel(function(pb: &testing::PB) {
                while pb.next() {
                    {
                        let err_1 = client.remove_all()
                        if err_1 != nil {
                            b_1.fatal(err_1)
                        }
                    }
                }
            })
            b_1.stop_timer()
            c1.close()
            c2.close()
            server_done.receive()
        })
    }
}
