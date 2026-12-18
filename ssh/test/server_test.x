// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module test

import net
import "golang.org/x/crypto/ssh"

struct ExitStatusMsg {
    export status: uint32 `json:"Status" xml:"Status,xdefault"`,
}

// goTestServer is a test Go SSH server that accepts public key and certificate
// authentication and replies with a 0 exit status to any exec request without
// running any commands.
struct GoTestServer {
    listener: net::Listener,
    config: &ssh::ServerConfig,
    done: Channel<struct {}>,
}

function new_test_server(config: &ssh::ServerConfig) -> (&GoTestServer, Error) {
    let mutable server = &GoTestServer { config: config }
    let (listener, err) = net::listen("tcp", "127.0.0.1:")
    if err != nil {
        return (nil, err)
    }
    server.listener = listener
    let done = Channel<struct {}>::new(1)
    server.done = done
    concurrently { server.accept_connections(done) }
    return (server, nil)
}

function (s: &GoTestServer).port() -> (string, Error) {
    let (_, port, err) = net::split_host_port(s.listener.addr().string())
    return (port, err)
}

function (s: &GoTestServer).accept_connections(done: Channel<struct {}>) {
    defer close(done)
    loop {
        let (c, mutable err) = s.listener.accept()
        if err != nil {
            return
        }
        let (_, chans, reqs, _tmp) = ssh::new_server_conn(c, s.config)
        err = _tmp
        if err != nil {
            return
        }
        concurrently { ssh::discard_requests(reqs) }
        defer c.close()
        for new_channel in chans {
            if new_channel.channel_type() != "session" {
                new_channel.reject(ssh::UNKNOWN_CHANNEL_TYPE, "unknown channel type")
                continue
            }
            let (channel, requests, mutable err_1) = new_channel.accept()
            if err_1 != nil {
                continue
            }
            concurrently { function(in: Channel<&ssh::Request>) {
                    for req in in {
                        let mutable ok = false
                        when req.type is {
                            "exec" => {
                                ok = true
                                concurrently { function() {
                                    channel.send_request("exit-status", false, ssh::marshal(&ExitStatusMsg { status: 0 }))
                                    channel.close()
                                }() }
                            }
                        }
                        if req.want_reply {
                            req.reply(ok, nil)
                        }
                    }
                }(requests) }
        }
    }
}

export function (s: &GoTestServer).close() -> Error {
    let err = s.listener.close()
    s.done.receive()
    return err
}
