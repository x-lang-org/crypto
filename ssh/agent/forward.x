// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module agent

import errors
import io
import net
import sync
import "golang.org/x/crypto/ssh"

// RequestAgentForwarding sets up agent forwarding for the session.
// ForwardToAgent or ForwardToRemote should be called to route
// the authentication requests.
export function request_agent_forwarding(session: &ssh::Session) -> Error {
    let (ok, err) = session.send_request("auth-agent-req@openssh.com", true, nil)
    if err != nil {
        return err
    }
    if not ok {
        return errors::new("forwarding request denied")
    }
    return nil
}

// ForwardToAgent routes authentication requests to the given keyring.
export function forward_to_agent(client: &ssh::Client, keyring: Agent) -> Error {
    let channels = client.handle_channel_open(CHANNEL_TYPE)
    if channels == nil {
        return errors::new("agent: already have handler for " + CHANNEL_TYPE)
    }
    concurrently { function() {
        for ch in channels {
            let (channel, reqs, err) = ch.accept()
            if err != nil {
                continue
            }
            concurrently { ssh::discard_requests(reqs) }
            concurrently { io::copy(io::discard, channel.stderr()) }
            concurrently { function() {
                serve_agent(keyring, channel)
                channel.close()
            }() }
        }
    }() }
    return nil
}

const CHANNEL_TYPE = "auth-agent@openssh.com"

// ForwardToRemote routes authentication requests to the ssh-agent
// process serving on the given unix socket.
export function forward_to_remote(client: &ssh::Client, addr: string) -> Error {
    let channels = client.handle_channel_open(CHANNEL_TYPE)
    if channels == nil {
        return errors::new("agent: already have handler for " + CHANNEL_TYPE)
    }
    let (conn, err) = net::dial("unix", addr)
    if err != nil {
        return err
    }
    conn.close()
    concurrently { function() {
        for ch in channels {
            let (channel, reqs, err_1) = ch.accept()
            if err_1 != nil {
                continue
            }
            concurrently { ssh::discard_requests(reqs) }
            concurrently { io::copy(io::discard, channel.stderr()) }
            concurrently { forward_unix_socket(channel, addr) }
        }
    }() }
    return nil
}

function forward_unix_socket(channel: ssh::Channel, addr: string) {
    let (conn, err) = net::dial("unix", addr)
    if err != nil {
        return
    }
    let wg: sync::WaitGroup = sync::WaitGroup {}
    wg.add(2)
    concurrently { function() {
        io::copy(conn, channel)
        assert_as<&net::UnixConn>(conn).close_write()
        wg.done()
    }() }
    concurrently { function() {
        io::copy(channel, conn)
        channel.close_write()
        wg.done()
    }() }
    wg.wait()
    conn.close()
    channel.close()
}
