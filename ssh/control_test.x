// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import bytes
import io
import strings
import testing

export function test_control_client_handshake(t: &testing::T) {
    let reqs = ([[byte]]) { ([byte]) { 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04 }, ([byte]) { 0x00, 0x00, 0x00, 0x08, 0x10, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x00 } }
    let resps_normal = ([[byte]]) { ([byte]) { 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04 }, ([byte]) { 0x00, 0x00, 0x00, 0x08, 0x80, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x00 } }
    for tt in ([struct { name: string, resps: [[byte]], expected_err: string }]) { struct { name: string, resps: [[byte]], expected_err: string } { name: "normal handshake", resps: resps_normal }, struct { name: string, resps: [[byte]], expected_err: string } { name: "length greater than max", resps: ([[byte]]) { ([byte]) { 0xff, 0xff, 0xff, 0xff }, resps_normal[1] }, expected_err: "message length 4294967295 exceeds maximum" }, struct { name: string, resps: [[byte]], expected_err: string } { name: "missing hello response", resps: ([[byte]]) { ([byte])::with_length(0) }, expected_err: "use of closed network connection" }, struct { name: string, resps: [[byte]], expected_err: string } { name: "hello response too short", resps: ([[byte]]) { ([byte]) { 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00 }, resps_normal[1] }, expected_err: "EOF" }, struct { name: string, resps: [[byte]], expected_err: string } { name: "bad hello response type", resps: ([[byte]]) { ([byte]) { 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04 }, resps_normal[1] }, expected_err: "expected hello response, got 0" }, struct { name: string, resps: [[byte]], expected_err: string } { name: "bad protocol version", resps: ([[byte]]) { ([byte]) { 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00 }, resps_normal[1] }, expected_err: "mux server has unsupported version 0" }, struct { name: string, resps: [[byte]], expected_err: string } { name: "missing server proxy response", resps: ([[byte]]) { resps_normal[0] }, expected_err: "use of closed network connection" }, struct { name: string, resps: [[byte]], expected_err: string } { name: "server proxy response too short", resps: ([[byte]]) { resps_normal[0], ([byte]) { 0x00, 0x00, 0x00, 0x06, 0x80, 0x00, 0x00, 0x0f, 0x00, 0x00 } }, expected_err: "EOF" }, struct { name: string, resps: [[byte]], expected_err: string } { name: "bad server proxy response type", resps: ([[byte]]) { resps_normal[0], ([byte]) { 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 } }, expected_err: "expected server proxy response, got 0" }, struct { name: string, resps: [[byte]], expected_err: string } { name: "bad request id", resps: ([[byte]]) { resps_normal[0], ([byte]) { 0x00, 0x00, 0x00, 0x08, 0x80, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x01 } }, expected_err: "expected request id 0, got 1" } } {
        t.run(tt.name, function(t_1: &testing::T) {
            let mutable done = Channel<Error>::new(1)
            let ok = function() -> boolean {
                let (c1, c2, mutable err) = net_pipe()
                if err != nil {
                    t_1.fatalf("netPipe: %v", err)
                }
                defer c1.close()
                defer c2.close()
                concurrently { function() {
                    defer close(done)
                    let (_, _, _, err_1) = new_control_client_conn(c2)
                    c2.write(([byte]) { 0 })
                    done.send(err_1)
                }() }
                let mutable i = 0
                while (i < reqs.length()) and (i < tt.resps.length()) {
                    let expected = reqs[i]
                    let buf = ([byte])::with_length(expected.length())
                    {
                        let (_, mutable err_2) = io::read_full(c1, buf)
                        if err_2 != nil {
                            t_1.errorf("error reading message %d: %v", i + 1, err_2)
                            return false
                        }
                    }
                    if not bytes::equal(buf, expected) {
                        t_1.errorf("unexpected message %d: got %v, want %v", i + 1, buf, expected)
                        return false
                    }
                    (_, err) = c1.write(tt.resps[i])
                    if err != nil {
                        t_1.errorf("error writing message %d: %v", i + 1, err)
                        return false
                    }
                    i += 1
                }
                let buf_1 = ([byte])::with_length(1)
                c1.read(buf_1)
                return true
            }()
            if not ok {
                return
            }
            let mutable err_3 = done.receive()
            if tt.expected_err != "" {
                if (err_3 == nil) or not strings::contains(err_3.error(), tt.expected_err) {
                    t_1.fatalf("got err %q; want err containing %q", err_3, tt.expected_err)
                }
                return
            }
            if err_3 != nil {
                t_1.fatalf("got err %q; want no err", err_3)
            }
        })
    }
}

export function test_control_client_transport(t: &testing::T) {
    struct Response {
        status: boolean,
        payload: [byte],
        err: Error,
    }
    for tt in ([struct { name: string, resp: [byte], resp_status: boolean, resp_payload: [byte], expected_err: string }]) { struct { name: string, resp: [byte], resp_status: boolean, resp_payload: [byte], expected_err: string } { name: "successful request", resp: ([byte]) { 0x00, 0x00, 0x00, 0x02, 0x00, 0x51 }, resp_status: true }, struct { name: string, resp: [byte], resp_status: boolean, resp_payload: [byte], expected_err: string } { name: "failed request", resp: ([byte]) { 0x00, 0x00, 0x00, 0x02, 0x00, 0x52 }, resp_status: false }, struct { name: string, resp: [byte], resp_status: boolean, resp_payload: [byte], expected_err: string } { name: "short response", resp: ([byte]) { 0x00, 0x00, 0x00, 0x00 }, expected_err: "EOF reading padding length" }, struct { name: string, resp: [byte], resp_status: boolean, resp_payload: [byte], expected_err: string } { name: "non-zero padding", resp: ([byte]) { 0x00, 0x00, 0x00, 0x03, 0x01, 0x51, 0x00 }, expected_err: "non-zero padding" }, struct { name: string, resp: [byte], resp_status: boolean, resp_payload: [byte], expected_err: string } { name: "zero length payload", resp: ([byte]) { 0x00, 0x00, 0x00, 0x01, 0x00 }, expected_err: "zero length control message" }, struct { name: string, resp: [byte], resp_status: boolean, resp_payload: [byte], expected_err: string } { name: "response with payload", resp: ([byte]) { 0x00, 0x00, 0x00, 0x05, 0x00, 0x51, 0x01, 0x02, 0x03 }, resp_status: true, resp_payload: ([byte]) { 1, 2, 3 } } } {
        t.run(tt.name, function(t_1: &testing::T) {
            let (c1, c2, mutable err) = net_pipe()
            if err != nil {
                t_1.fatalf("netPipe: %v", err)
            }
            defer c1.close()
            defer c2.close()
            c1.write(([byte]) { 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x08, 0x80, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00, 0x00 })
            let (conn, chans, reqs, _tmp) = new_control_client_conn(c2)
            err = _tmp
            if err != nil {
                t_1.fatal(err)
            }
            {
                let algs = assert_as<AlgorithmsConnMetadata>(conn).algorithms()
                if algs != (NegotiatedAlgorithms {}) {
                    t_1.errorf("got algorithms %+v, want zero value", algs)
                }
            }
            let client = new_client(conn, chans, reqs)
            let mutable done = Channel<Response>::new(1)
            concurrently { function() {
                defer close(done)
                let (status, payload, err_1) = client.send_request("hello", true, nil)
                if err_1 != nil {
                    done.send(Response { err: client.wait() })
                    return
                }
                done.send(Response { status: status, payload: payload })
            }() }
            io::copy_n(io::discard, c1, 24)
            let expected_req = ([byte]) { 0x00, 0x00, 0x00, 0x0c, 0x00, 0x50, 0x00, 0x00, 0x00, 0x05, 'h', 'e', 'l', 'l', 'o', 0x01 }
            let buf = ([byte])::with_length(expected_req.length())
            {
                let (_, mutable err_2) = io::read_full(c1, buf)
                if err_2 != nil {
                    t_1.fatalf("reading request: %v", err_2)
                }
            }
            if not bytes::equal(buf, expected_req) {
                t_1.fatalf("got request %v; want %v", buf, expected_req)
            }
            c1.write(tt.resp)
            let resp = done.receive()
            if tt.expected_err != "" {
                if (resp.err == nil) or not strings::contains(resp.err.error(), tt.expected_err) {
                    t_1.fatalf("got err %q; want err containing %q", resp.err, tt.expected_err)
                }
                return
            }
            if resp.err != nil {
                t_1.fatalf("got err %q; want no err", resp.err)
            }
            if resp.status != tt.resp_status {
                t_1.fatalf("got status %v; want %v", resp.status, tt.resp_status)
            }
            if not bytes::equal(resp.payload, tt.resp_payload) {
                t_1.errorf("got payload %v; want %v", resp.payload, tt.resp_payload)
            }
        })
    }
}
