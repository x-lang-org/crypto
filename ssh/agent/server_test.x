// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module agent

import crypto
import crypto.dsa
import crypto.rand
import fmt
import io
import math.rand as pseudorand
import reflect
import strings
import testing
import time
import "golang.org/x/crypto/ssh"

export function test_server(t: &testing::T) {
    let (c1, c2, err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let client = new_client(c1)
    concurrently { serve_agent(new_keyring(), c2) }
    test_agent_interface(t, client, test_private_keys["rsa"], nil, 0)
}

export function test_lock_server(t: &testing::T) {
    test_lock_agent(new_keyring(), t)
}

export function test_setup_forward_agent(t: &testing::T) {
    let (a, b, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer a.close()
    defer b.close()
    let (_, socket, cleanup) = start_open_ssh_agent(t)
    defer cleanup()
    let server_conf = ssh::ServerConfig { no_client_auth: true }
    server_conf.add_host_key(test_signers["rsa"])
    let mutable incoming = Channel<&ssh::ServerConn>::new(1)
    concurrently { function() {
        let (conn, _, _, err_1) = ssh::new_server_conn(a, &server_conf)
        incoming.send(conn)
        if err_1 != nil {
            t.errorf("NewServerConn error: %v", err_1)
            return
        }
    }() }
    let conf = ssh::ClientConfig { host_key_callback: ssh::insecure_ignore_host_key() }
    let (conn_1, chans, mutable reqs, _tmp) = ssh::new_client_conn(b, "", &conf)
    err = _tmp
    if err != nil {
        t.fatalf("NewClientConn: %v", err)
    }
    let client = ssh::new_client(conn_1, chans, reqs)
    {
        let mutable err_2 = forward_to_remote(client, socket)
        if err_2 != nil {
            t.fatalf("SetupForwardAgent: %v", err_2)
        }
    }
    let server = incoming.receive()
    if server == nil {
        t.fatal("Unable to get server")
    }
    let (ch, _tmp_1, _tmp_2) = server.open_channel(CHANNEL_TYPE, nil)
    reqs = _tmp_1
    err = _tmp_2
    if err != nil {
        t.fatalf("OpenChannel(%q): %v", CHANNEL_TYPE, err)
    }
    concurrently { ssh::discard_requests(reqs) }
    let agent_client = new_client(ch)
    test_agent_interface(t, agent_client, test_private_keys["rsa"], nil, 0)
    conn_1.close()
}

export function test_forward_agent_discards_stderr(t: &testing::T) {
    let (a, b, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer a.close()
    defer b.close()
    let server_conf = ssh::ServerConfig { no_client_auth: true }
    server_conf.add_host_key(test_signers["rsa"])
    let mutable incoming = Channel<&ssh::ServerConn>::new(1)
    concurrently { function() {
        let (conn, _, _, err_1) = ssh::new_server_conn(a, &server_conf)
        incoming.send(conn)
        if err_1 != nil {
            t.errorf("NewServerConn error: %v", err_1)
            return
        }
    }() }
    let conf = ssh::ClientConfig { host_key_callback: ssh::insecure_ignore_host_key() }
    let (conn_1, chans, reqs, _tmp) = ssh::new_client_conn(b, "", &conf)
    err = _tmp
    if err != nil {
        t.fatalf("NewClientConn: %v", err)
    }
    let client = ssh::new_client(conn_1, chans, reqs)
    defer client.close()
    {
        let mutable err_2 = forward_to_agent(client, new_keyring())
        if err_2 != nil {
            t.fatalf("ForwardToAgent: %v", err_2)
        }
    }
    let server = incoming.receive()
    if server == nil {
        t.fatal("Unable to get server")
    }
    defer server.close()
    let (ch, chan_reqs, _tmp_1) = server.open_channel(CHANNEL_TYPE, nil)
    err = _tmp_1
    if err != nil {
        t.fatalf("OpenChannel(%q): %v", CHANNEL_TYPE, err)
    }
    concurrently { ssh::discard_requests(chan_reqs) }
    defer ch.close()
    const PAYLOAD = 4 * 1024 * 1024
    let mutable done = Channel<Error>::new(1)
    concurrently { function() {
        let buf = ([byte])::with_length(32 * 1024)
        let mutable remaining = PAYLOAD
        while remaining > 0 {
            let mutable n = buf.length()
            if remaining < n {
                n = remaining
            }
            let (w, err_3) = ch.stderr().write(buf[..<n])
            if err_3 != nil {
                done.send(err_3)
                return
            }
            remaining -= w
        }
        done.send(nil)
    }() }
    wait race {
        let mutable err_4 = done.receive() => {
            if err_4 != nil {
                t.fatalf("write to stderr: %v", err_4)
            }
        }
        time::after(10 * time::SECOND).receive() => {
            t.fatal("write to stderr blocked: ForwardToAgent is not draining channel.Stderr()")
        }
    }
    {
        let (_, mutable err_5) = new_client(ch).list()
        if err_5 != nil {
            t.fatalf("List after stderr flood: %v", err_5)
        }
    }
}

export function test_v1_protocol_messages(t: &testing::T) {
    let (c1, c2, err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let c = new_client(c1)
    concurrently { serve_agent(new_keyring(), c2) }
    test_v1_protocol_messages_1(t, assert_as<&Client>(c))
}

function test_v1_protocol_messages_1(t: &testing::T, c: &Client) {
    let (mutable reply, mutable err) = c.call(([byte]) { AGENT_REQUEST_V1_IDENTITIES })
    if err != nil {
        t.fatalf("v1 request all failed: %v", err)
    }
    {
        let (msg, ok) = try_as<&AgentV1IdentityMsg>(reply)
        if not ok or (msg.numkeys != 0) {
            t.fatalf("invalid request all response: %#v", reply)
        }
    }
    (reply, err) = c.call(([byte]) { AGENT_REMOVE_ALL_V1_IDENTITIES })
    if err != nil {
        t.fatalf("v1 remove all failed: %v", err)
    }
    {
        let (_, ok_1) = try_as<&SuccessAgentMsg>(reply)
        if not ok_1 {
            t.fatalf("invalid remove all response: %#v", reply)
        }
    }
}

function verify_key(ssh_agent: Agent) -> Error {
    let (keys, mutable err) = ssh_agent.list()
    if err != nil {
        return fmt::errorf("listing keys: %v", err)
    }
    if keys.length() != 1 {
        return fmt::errorf("bad number of keys found. expected 1, got %d", keys.length())
    }
    let buf = ([byte])::with_length(128)
    {
        let (_, mutable err_1) = rand::read(buf)
        if err_1 != nil {
            return fmt::errorf("rand: %v", err_1)
        }
    }
    let (sig, _tmp) = ssh_agent.sign(keys[0], buf)
    err = _tmp
    if err != nil {
        return fmt::errorf("sign: %v", err)
    }
    {
        let mutable err_2 = keys[0].verify(buf, sig)
        if err_2 != nil {
            return fmt::errorf("verify: %v", err_2)
        }
    }
    return nil
}

function add_key_to_agent(key: crypto::PrivateKey) -> Error {
    let ssh_agent = new_keyring()
    {
        let err = ssh_agent.add(AddedKey { private_key: key })
        if err != nil {
            return fmt::errorf("add: %v", err)
        }
    }
    return verify_key(ssh_agent)
}

export function test_dsa_key_unsupported(t: &testing::T) {
    let s = &Server { agent: new_keyring() }
    for algo in ([string]) { ssh::INSECURE_KEY_ALGO_DSA, ssh::INSECURE_CERT_ALGO_DS_AV01 } {
        let req = ssh::marshal(struct { export type: string `sshtype:"17|25" json:"Type" xml:"Type,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } { type: algo })
        {
            let err = s.insert_identity(req)
            if err == nil {
                t.errorf("server accepted a %s key", algo)
            }
        }
    }
    let priv = &dsa::PrivateKey {}
    {
        let err_1 = new_keyring().add(AddedKey { private_key: priv })
        if err_1 == nil {
            t.error("keyring accepted a DSA key")
        }
    }
    let (agent, cleanup) = start_keyring_agent(t)
    defer cleanup()
    {
        let err_2 = agent.add(AddedKey { private_key: priv })
        if err_2 == nil {
            t.error("client sent a DSA key")
        }
    }
}

export function test_key_types(t: &testing::T) {
    for (k, v) in test_private_keys {
        {
            let err = add_key_to_agent(v)
            if err != nil {
                t.errorf("error adding key type %s, %v", k, err)
            }
        }
        {
            let err_1 = add_cert_to_agent_sock(v, nil)
            if err_1 != nil {
                t.errorf("error adding key type %s, %v", k, err_1)
            }
        }
    }
}

function add_cert_to_agent_sock(key: crypto::PrivateKey, cert: &ssh::Certificate) -> Error {
    let (a, b, err) = net_pipe()
    if err != nil {
        return err
    }
    let agent_server = new_keyring()
    concurrently { serve_agent(agent_server, a) }
    let agent_client = new_client(b)
    {
        let err_1 = agent_client.add(AddedKey { private_key: key, certificate: cert })
        if err_1 != nil {
            return fmt::errorf("add: %v", err_1)
        }
    }
    return verify_key(agent_client)
}

function add_cert_to_agent(key: crypto::PrivateKey, cert: &ssh::Certificate) -> Error {
    let ssh_agent = new_keyring()
    {
        let err = ssh_agent.add(AddedKey { private_key: key, certificate: cert })
        if err != nil {
            return fmt::errorf("add: %v", err)
        }
    }
    return verify_key(ssh_agent)
}

export function test_cert_types(t: &testing::T) {
    for (key_type, key) in test_public_keys {
        let cert = &ssh::Certificate { valid_principals: ([string]) { "gopher1" }, valid_after: 0, valid_before: ssh::CERT_TIME_INFINITY, key: key, serial: 1, cert_type: ssh::USER_CERT, signature_key: test_public_keys["rsa"], Permissions: ssh::Permissions { critical_options: ({string: string})::new(), extensions: ({string: string})::new() } }
        {
            let err = cert.sign_cert(rand::reader, test_signers["rsa"])
            if err != nil {
                t.fatalf("signcert: %v", err)
            }
        }
        {
            let err_1 = add_cert_to_agent(test_private_keys[key_type], cert)
            if err_1 != nil {
                t.fatalf("%v", err_1)
            }
        }
        {
            let err_2 = add_cert_to_agent_sock(test_private_keys[key_type], cert)
            if err_2 != nil {
                t.fatalf("%v", err_2)
            }
        }
    }
}

export function test_parse_constraints(t: &testing::T) {
    let msg = ConstrainLifetimeAgentMsg { lifetime_secs: pseudorand::uint32_val() }
    let (lifetime_secs, _, _, mutable err) = parse_constraints(ssh::marshal(msg))
    if err != nil {
        t.fatalf("parseConstraints: %v", err)
    }
    if lifetime_secs != msg.lifetime_secs {
        t.errorf("got lifetime %v, want %v", lifetime_secs, msg.lifetime_secs)
    }
    let (_, confirm_before_use, _, _tmp) = parse_constraints(([byte]) { AGENT_CONSTRAIN_CONFIRM })
    err = _tmp
    if err != nil {
        t.fatalf("%v", err)
    }
    if not confirm_before_use {
        t.error("got comfirmBeforeUse == false")
    }
    let mutable data: [byte] = nil
    let mutable expect: [ConstraintExtension] = nil
    {
        let mutable i = 0
        while i < 10 {
            let ext = ConstraintExtension { extension_name: fmt::sprintf("name%d", i), extension_details: (fmt::sprintf("details: %d", i) as [byte]) }
            expect = expect.appending(ext)
            if (i % 2) == 0 {
                data = data.appending(AGENT_CONSTRAIN_EXTENSION)
            } else {
                data = data.appending(AGENT_CONSTRAIN_EXTENSION_V00)
            }
            data = data.extend(ssh::marshal(ext))
            i += 1
        }
    }
    let (_, _, extensions, _tmp_1) = parse_constraints(data)
    err = _tmp_1
    if err != nil {
        t.fatalf("%v", err)
    }
    if not reflect::deep_equal(expect, extensions) {
        t.errorf("got extension %v, want %v", extensions, expect)
    }
    (_, _, _, err) = parse_constraints(([byte]) { 1 })
    if err != io::err_unexpected_eof {
        t.errorf("got %v, want %v", err, io::err_unexpected_eof)
    }
    (_, _, _, err) = parse_constraints(([byte]) { 128 })
    if (err == nil) or not strings::contains(err.error(), "unknown constraint") {
        t.errorf("unexpected error: %v", err)
    }
}

export function test_parse_ed25519_key_short_panic(t: &testing::T) {
    let msg = ssh::marshal(Ed25519KeyMsg { type: ssh::KEY_ALGO_ED25519, pub: ([byte]) { 1, 2, 3 }, priv: ([byte]) { 1, 2, 3, 4, 5 } })
    let (a, b, mutable err) = net_pipe()
    if err != nil {
        t.fatal(err)
    }
    defer a.close()
    defer b.close()
    let mutable done = Channel<Error>::new(1)
    concurrently { function() {
        done.send(serve_agent(new_keyring(), a))
    }() }
    let c = new_client(b)
    (_, err) = assert_as<&Client>(c).call(msg)
    if err != nil {
        t.fatal(err)
    }
    let (keys, _tmp) = c.list()
    err = _tmp
    if err != nil {
        t.fatalf("agent died: %v", err)
    }
    if keys.length() != 0 {
        t.error("short ed25519 key was accepted into keyring")
    }
}
