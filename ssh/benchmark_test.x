// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import errors
import fmt
import io
import net
import testing

struct Server {
    export &ServerConn,
    chans: Channel<NewChannel>,
}

function new_server(c: net::Conn, conf: &ServerConfig) -> (&Server, Error) {
    let (sconn, chans, reqs, err) = new_server_conn(c, conf)
    if err != nil {
        return (nil, err)
    }
    concurrently { discard_requests(reqs) }
    return (&Server { ServerConn: sconn, chans: chans }, nil)
}

export function (s: &Server).accept() -> (NewChannel, Error) {
    let (n, ok) = s.chans.receive()
    if not ok {
        return (nil, io::eof)
    }
    return (n, nil)
}

function ssh_pipe() -> (Conn, &Server, Error) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        return (nil, nil, err)
    }
    let client_conf = ClientConfig { user: "user", host_key_callback: insecure_ignore_host_key() }
    let server_conf = ServerConfig { no_client_auth: true }
    server_conf.add_host_key(test_signers["ecdsa"])
    let mutable done = Channel<&Server>::new(1)
    concurrently { function() {
        let (server, err_1) = new_server(c2, &server_conf)
        if err_1 != nil {
            done.send(nil)
        }
        done.send(server)
    }() }
    let (client, _, reqs, _tmp) = new_client_conn(c1, "", &client_conf)
    err = _tmp
    if err != nil {
        return (nil, nil, err)
    }
    let server_1 = done.receive()
    if server_1 == nil {
        return (nil, nil, errors::new("server handshake failed."))
    }
    concurrently { discard_requests(reqs) }
    return (client, server_1, nil)
}

export function benchmark_end_to_end(b: &testing::B) {
    b.stop_timer()
    let (client, server, mutable err) = ssh_pipe()
    if err != nil {
        b.fatalf("sshPipe: %v", err)
    }
    defer client.close()
    defer server.close()
    let size = (1 << 20)
    let input = ([byte])::with_length(size)
    let output = ([byte])::with_length(size)
    b.set_bytes((size as int64))
    let mutable done = Channel<integer>::new(1)
    concurrently { function() {
        let (new_ch, mutable err_1) = server.accept()
        if err_1 != nil {
            panic(fmt::sprintf("Client: %v", err_1))
        }
        let (ch, incoming, _tmp) = new_ch.accept()
        err_1 = _tmp
        if err_1 != nil {
            panic(fmt::sprintf("Accept: %v", err_1))
        }
        concurrently { discard_requests(incoming) }
        {
            let mutable i = 0
            while i < b.n {
                {
                    let (_, mutable err_2) = io::read_full(ch, output)
                    if err_2 != nil {
                        panic(fmt::sprintf("ReadFull: %v", err_2))
                    }
                }
                i += 1
            }
        }
        ch.close()
        done.send(1)
    }() }
    let (ch_1, in, _tmp_1) = client.open_channel("speed", nil)
    err = _tmp_1
    if err != nil {
        b.fatalf("OpenChannel: %v", err)
    }
    concurrently { discard_requests(in) }
    b.reset_timer()
    b.start_timer()
    {
        let mutable i_1 = 0
        while i_1 < b.n {
            {
                let (_, mutable err_3) = ch_1.write(input)
                if err_3 != nil {
                    b.fatalf("WriteFull: %v", err_3)
                }
            }
            i_1 += 1
        }
    }
    ch_1.close()
    b.stop_timer()
    done.receive()
}
