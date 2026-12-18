// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module agent

import bytes
import crypto.ed25519
import crypto.rand
import encoding.binary
import errors
import io
import net
import os
import os.exec
import path.filepath
import runtime
import strconv
import strings
import testing
import time
import "golang.org/x/crypto/ssh"

// startOpenSSHAgent executes ssh-agent, and returns an Agent interface to it.
function start_open_ssh_agent(t: &testing::T) -> (ExtendedAgent, string, () -> unit) {
    let mutable socket: string = ""
    _ = socket
    if testing::short() {
        t.skip("skipping test due to -short")
    }
    if runtime::GOOS == "windows" {
        t.skip("skipping on windows, we don't support connecting to the ssh-agent via a named pipe")
    }
    let (bin, mutable err) = exec::look_path("ssh-agent")
    if err != nil {
        t.skip("could not find ssh-agent")
    }
    let (dir, _tmp) = os::mkdir_temp("", "sshagent")
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    t.cleanup(function() {
        os::remove_all(dir)
    })
    let mutable cmd = exec::command(bin, "-s", "-a", filepath::join(dir, "agent.sock"))
    cmd.env = ([string]) { "HOME=" + t.temp_dir() }
    cmd.stderr = &bytes::Buffer {}
    let (out, _tmp_1) = cmd.output()
    err = _tmp_1
    if err != nil {
        t.fatalf("%s failed: %v\n%s", strings::join(cmd.args, " "), err, cmd.stderr)
    }
    let fields = bytes::split(out, (";" as [byte]))
    let mutable line = bytes::split_n(fields[0], ("=" as [byte]), 2)
    line[0] = bytes::trim_left(line[0], "\n")
    if (line[0] as string) != "SSH_AUTH_SOCK" {
        t.fatalf("could not find key SSH_AUTH_SOCK in %q", fields[0])
    }
    socket = (line[1] as string)
    line = bytes::split_n(fields[2], ("=" as [byte]), 2)
    line[0] = bytes::trim_left(line[0], "\n")
    if (line[0] as string) != "SSH_AGENT_PID" {
        t.fatalf("could not find key SSH_AGENT_PID in %q", fields[2])
    }
    let pid_str = line[1]
    let (pid, _tmp_2) = strconv::atoi((pid_str as string))
    err = _tmp_2
    if err != nil {
        t.fatalf("Atoi(%q): %v", pid_str, err)
    }
    let (conn, _tmp_3) = net::dial("unix", (socket as string))
    err = _tmp_3
    if err != nil {
        t.fatalf("net.Dial: %v", err)
    }
    let ac = new_client(conn)
    return (ac, socket, function() {
        let (proc, _) = os::find_process(pid)
        if proc != nil {
            proc.kill()
        }
        conn.close()
    })
}

function start_agent(t: &testing::T, agent: Agent) -> (ExtendedAgent, () -> unit) {
    let (c1, c2, err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    concurrently { serve_agent(agent, c2) }
    return (new_client(c1), function() {
        c1.close()
        c2.close()
    })
}

// startKeyringAgent uses Keyring to simulate a ssh-agent Server and returns a client.
function start_keyring_agent(t: &testing::T) -> (ExtendedAgent, () -> unit) {
    return start_agent(t, new_keyring())
}

function test_open_ssh_agent(t: &testing::T, key: any, cert: &ssh::Certificate, lifetime_secs: uint32) {
    let (agent, _, cleanup) = start_open_ssh_agent(t)
    defer cleanup()
    test_agent_interface(t, agent, key, cert, lifetime_secs)
}

function test_keyring_agent(t: &testing::T, key: any, cert: &ssh::Certificate, lifetime_secs: uint32) {
    let (agent, cleanup) = start_keyring_agent(t)
    defer cleanup()
    test_agent_interface(t, agent, key, cert, lifetime_secs)
}

function test_agent_interface(t: &testing::T, agent: ExtendedAgent, key: any, cert: &ssh::Certificate, lifetime_secs: uint32) {
    let (signer, mutable err) = ssh::new_signer_from_key(key)
    if err != nil {
        t.fatalf("NewSignerFromKey(%T): %v", key, err)
    }
    {
        let (keys, mutable err_1) = agent.list()
        if err_1 != nil {
            t.fatalf("RequestIdentities: %v", err_1)
        } else if keys.length() > 0 {
            t.fatalf("got %d keys, want 0: %v", keys.length(), keys)
        }
    }
    let mutable pub_key: ssh::PublicKey = nil
    if cert != nil {
        err = agent.add(AddedKey { private_key: key, certificate: cert, comment: "comment", lifetime_secs: lifetime_secs })
        pub_key = cert
    } else {
        err = agent.add(AddedKey { private_key: key, comment: "comment", lifetime_secs: lifetime_secs })
        pub_key = signer.public_key()
    }
    if err != nil {
        t.fatalf("insert(%T): %v", key, err)
    }
    {
        let (keys_1, mutable err_2) = agent.list()
        if err_2 != nil {
            t.fatalf("List: %v", err_2)
        } else if keys_1.length() != 1 {
            t.fatalf("got %v, want 1 key", keys_1)
        } else if keys_1[0].comment != "comment" {
            t.fatalf("key comment: got %v, want %v", keys_1[0].comment, "comment")
        } else if not bytes::equal(keys_1[0].blob, pub_key.marshal()) {
            t.fatalf("key mismatch")
        }
    }
    let data = ("hello" as [byte])
    let (mutable sig, _tmp) = agent.sign(pub_key, data)
    err = _tmp
    if err != nil {
        t.logf("sign failed with key type %q", pub_key.type())
        if (pub_key.type() != ssh::KEY_ALGO_RSA) and (pub_key.type() != ssh::CERT_ALGO_RS_AV01) {
            t.fatalf("Sign(%s): %v", pub_key.type(), err)
        }
    } else {
        {
            let mutable err_3 = pub_key.verify(data, sig)
            if err_3 != nil {
                t.logf("verify failed with key type %q", pub_key.type())
                if pub_key.type() != ssh::KEY_ALGO_RSA {
                    t.fatalf("Verify(%s): %v", pub_key.type(), err_3)
                }
            }
        }
    }
    if pub_key.type() == ssh::KEY_ALGO_RSA {
        let ssh_flag_test = function(flag: SignatureFlags, expected_sig_format: string) {
            (sig, err) = agent.sign_with_flags(pub_key, data, flag)
            if err != nil {
                t.fatalf("SignWithFlags(%s): %v", pub_key.type(), err)
            }
            if sig.format != expected_sig_format {
                t.fatalf("Signature format didn't match expected value: %s != %s", sig.format, expected_sig_format)
            }
            {
                let mutable err_4 = pub_key.verify(data, sig)
                if err_4 != nil {
                    t.fatalf("Verify(%s): %v", pub_key.type(), err_4)
                }
            }
        }
        ssh_flag_test(SIGNATURE_FLAG_RSA_SHA256, ssh::KEY_ALGO_RSASHA256)
        ssh_flag_test(SIGNATURE_FLAG_RSA_SHA512, ssh::KEY_ALGO_RSASHA512)
    }
    if lifetime_secs > 0 {
        time::sleep((time::SECOND * (lifetime_secs as time::Duration)) + (100 * time::MILLISECOND))
        let (keys_2, mutable err_5) = agent.list()
        if err_5 != nil {
            t.fatalf("List: %v", err_5)
        }
        if keys_2.length() > 0 {
            t.fatalf("key not expired")
        }
    }
}

export function test_malformed_requests(t: &testing::T) {
    let keyring_agent = new_keyring()
    let test_case = function(t_1: &testing::T, request_bytes: [byte], want_server_err: boolean) {
        let (c, s) = net::pipe()
        defer c.close()
        defer s.close()
        concurrently { function() {
            let (_, err) = c.write(request_bytes)
            if err != nil {
                t_1.errorf("Unexpected error writing raw bytes on connection: %v", err)
            }
            c.close()
        }() }
        let err_1 = serve_agent(keyring_agent, s)
        if err_1 == nil {
            t_1.error("ServeAgent should have returned an error to malformed input")
        } else {
            if (err_1 != io::eof) != want_server_err {
                t_1.errorf("ServeAgent returned expected error: %v", err_1)
            }
        }
    }
    let test_cases = ([struct { name: string, request_bytes: [byte], want_server_err: boolean }]) { struct { name: string, request_bytes: [byte], want_server_err: boolean } { name: "Empty request", request_bytes: ([byte])::with_length(0), want_server_err: false }, struct { name: string, request_bytes: [byte], want_server_err: boolean } { name: "Short header", request_bytes: ([byte]) { 0x00 }, want_server_err: true }, struct { name: string, request_bytes: [byte], want_server_err: boolean } { name: "Empty body", request_bytes: ([byte]) { 0x00, 0x00, 0x00, 0x00 }, want_server_err: true }, struct { name: string, request_bytes: [byte], want_server_err: boolean } { name: "Short body", request_bytes: ([byte]) { 0x00, 0x00, 0x00, 0x01 }, want_server_err: false } }
    for tc in test_cases {
        t.run(tc.name, function(t_2: &testing::T) {
            test_case(t_2, tc.request_bytes, tc.want_server_err)
        })
    }
}

export function test_agent(t: &testing::T) {
    for key_type in ([string]) { "rsa", "ecdsa", "ed25519" } {
        test_open_ssh_agent(t, test_private_keys[key_type], nil, 0)
        test_keyring_agent(t, test_private_keys[key_type], nil, 0)
    }
}

export function test_cert(t: &testing::T) {
    let cert = &ssh::Certificate { key: test_public_keys["rsa"], valid_principals: ([string]) { "gopher1" }, valid_before: ssh::CERT_TIME_INFINITY, cert_type: ssh::USER_CERT }
    cert.sign_cert(rand::reader, test_signers["ecdsa"])
    test_open_ssh_agent(t, test_private_keys["rsa"], cert, 0)
    test_keyring_agent(t, test_private_keys["rsa"], cert, 0)
}

// netListener creates a localhost network listener.
function net_listener() -> (net::Listener, Error) {
    let (mutable listener, mutable err) = net::listen("tcp", "127.0.0.1:0")
    if err != nil {
        (listener, err) = net::listen("tcp", "[::1]:0")
        if err != nil {
            return (nil, err)
        }
    }
    return (listener, nil)
}

// netPipe is analogous to net.Pipe, but it uses a real net.Conn, and
// therefore is buffered (net.Pipe deadlocks if both sides start with
// a write.)
function net_pipe() -> (net::Conn, net::Conn, Error) {
    let (listener, mutable err) = net_listener()
    if err != nil {
        return (nil, nil, err)
    }
    defer listener.close()
    let (c1, _tmp) = net::dial("tcp", listener.addr().string())
    err = _tmp
    if err != nil {
        return (nil, nil, err)
    }
    let (c2, _tmp_1) = listener.accept()
    err = _tmp_1
    if err != nil {
        c1.close()
        return (nil, nil, err)
    }
    return (c1, c2, nil)
}

export function test_server_response_too_large(t: &testing::T) {
    let (a, b, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    let done = Channel<struct {}>::new()
    defer function() {
        done.receive()
    }()
    defer a.close()
    defer b.close()
    let mutable response: IdentitiesAnswerAgentMsg = IdentitiesAnswerAgentMsg {}
    response.num_keys = 1
    response.keys = ([byte])::with_length(MAX_AGENT_RESPONSE_BYTES + 1)
    let agent = new_client(a)
    concurrently { function() {
        defer close(done)
        let (n, err_1) = b.write(ssh::marshal(response))
        if n < 4 {
            if runtime::GOOS == "plan9" {
                {
                    let (e1, ok) = try_as<&net::OpError>(err_1)
                    if ok {
                        {
                            let (e2, ok_1) = try_as<&os::PathError>(e1.err)
                            if ok_1 {
                                when e2.err.error() is {
                                    "Hangup" | "i/o on hungup channel" => {
                                        return
                                    }
                                }
                            }
                        }
                    }
                }
            }
            t.errorf("At least 4 bytes (the response size) should have been successfully written: %d < 4: %v", n, err_1)
        }
    }() }
    (_, err) = agent.list()
    if err == nil {
        t.fatal("Did not get error result")
    }
    if err.error() != "agent: client error: response too large" {
        t.fatal("Did not get expected error result")
    }
}

export function test_invalid_responses(t: &testing::T) {
    let (a, b, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    let done = Channel<struct {}>::new()
    defer function() {
        done.receive()
    }()
    defer a.close()
    defer b.close()
    let agent = new_client(a)
    concurrently { function() {
        defer close(done)
        let resp = ([byte]) { AGENT_SUCCESS }
        let msg = ([byte])::with_length(4 + resp.length())
        binary::big_endian.put_uint32(msg[..<4], (resp.length() as uint32))
        msg[4..].copy_from(resp)
        {
            let (_, err_1) = b.write(msg)
            if err_1 != nil {
                t.errorf("unexpected error sending agent reply: %v", err_1)
                b.close()
                return
            }
        }
        {
            let (_, err_2) = b.write(msg)
            if err_2 != nil {
                t.errorf("unexpected error sending agent reply: %v", err_2)
                b.close()
            }
        }
    }() }
    (_, err) = agent.list()
    if err == nil {
        t.fatal("error expected")
    }
    if not strings::contains(err.error(), "failed to list keys, unexpected message type") {
        t.fatalf("unexpected error: %v", err)
    }
    (_, err) = agent.sign(test_public_keys["rsa"], ("message" as [byte]))
    if err == nil {
        t.fatal("error expected")
    }
    if not strings::contains(err.error(), "failed to sign challenge, unexpected message type") {
        t.fatalf("unexpected error: %v", err)
    }
}

export function test_auth(t: &testing::T) {
    let (agent, _, cleanup) = start_open_ssh_agent(t)
    defer cleanup()
    let (a, b, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer a.close()
    defer b.close()
    {
        let mutable err_1 = agent.add(AddedKey { private_key: test_private_keys["rsa"], comment: "comment" })
        if err_1 != nil {
            t.errorf("Add: %v", err_1)
        }
    }
    let mutable server_conf = ssh::ServerConfig {}
    server_conf.add_host_key(test_signers["rsa"])
    server_conf.public_key_callback = function(c: ssh::ConnMetadata, key: ssh::PublicKey) -> (&ssh::Permissions, Error) {
        if bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
            return (nil, nil)
        }
        return (nil, errors::new("pubkey rejected"))
    }
    concurrently { function() {
        let (conn, _, _, err_2) = ssh::new_server_conn(a, &server_conf)
        if err_2 != nil {
            t.errorf("NewServerConn error: %v", err_2)
            return
        }
        conn.close()
    }() }
    let mutable conf = ssh::ClientConfig { host_key_callback: ssh::insecure_ignore_host_key() }
    conf.auth = conf.auth.appending(ssh::public_keys_callback(agent.signers))
    let (conn_1, _, _, _tmp) = ssh::new_client_conn(b, "", &conf)
    err = _tmp
    if err != nil {
        t.fatalf("NewClientConn: %v", err)
    }
    conn_1.close()
}

export function test_lock_open_ssh_agent(t: &testing::T) {
    let (agent, _, cleanup) = start_open_ssh_agent(t)
    defer cleanup()
    test_lock_agent(agent, t)
}

export function test_lock_keyring_agent(t: &testing::T) {
    let (agent, cleanup) = start_keyring_agent(t)
    defer cleanup()
    test_lock_agent(agent, t)
}

function test_lock_agent(agent: Agent, t: &testing::T) {
    {
        let err = agent.add(AddedKey { private_key: test_private_keys["rsa"], comment: "comment 1" })
        if err != nil {
            t.errorf("Add: %v", err)
        }
    }
    {
        let err_1 = agent.add(AddedKey { private_key: test_private_keys["ecdsa"], comment: "comment ecdsa" })
        if err_1 != nil {
            t.errorf("Add: %v", err_1)
        }
    }
    {
        let (keys, err_2) = agent.list()
        if err_2 != nil {
            t.errorf("List: %v", err_2)
        } else if keys.length() != 2 {
            t.errorf("Want 2 keys, got %v", keys)
        }
    }
    let passphrase = ("secret" as [byte])
    {
        let err_3 = agent.lock(passphrase)
        if err_3 != nil {
            t.errorf("Lock: %v", err_3)
        }
    }
    {
        let (keys_1, err_4) = agent.list()
        if err_4 != nil {
            t.errorf("List: %v", err_4)
        } else if keys_1.length() != 0 {
            t.errorf("Want 0 keys, got %v", keys_1)
        }
    }
    let (signer, _) = ssh::new_signer_from_key(test_private_keys["rsa"])
    {
        let (_, err_5) = agent.sign(signer.public_key(), ("hello" as [byte]))
        if err_5 == nil {
            t.fatalf("Sign did not fail")
        }
    }
    {
        let err_6 = agent.remove(signer.public_key())
        if err_6 == nil {
            t.fatalf("Remove did not fail")
        }
    }
    {
        let err_7 = agent.remove_all()
        if err_7 == nil {
            t.fatalf("RemoveAll did not fail")
        }
    }
    {
        let err_8 = agent.unlock(nil)
        if err_8 == nil {
            t.errorf("Unlock with wrong passphrase succeeded")
        }
    }
    {
        let err_9 = agent.unlock(passphrase)
        if err_9 != nil {
            t.errorf("Unlock: %v", err_9)
        }
    }
    {
        let err_10 = agent.remove(signer.public_key())
        if err_10 != nil {
            t.fatalf("Remove: %v", err_10)
        }
    }
    {
        let (keys_2, err_11) = agent.list()
        if err_11 != nil {
            t.errorf("List: %v", err_11)
        } else if keys_2.length() != 1 {
            t.errorf("Want 1 keys, got %v", keys_2)
        }
    }
}

function test_open_ssh_agent_lifetime(t: &testing::T) {
    let (agent, _, cleanup) = start_open_ssh_agent(t)
    defer cleanup()
    test_agent_lifetime(t, agent)
}

function test_keyring_agent_lifetime(t: &testing::T) {
    let (agent, cleanup) = start_keyring_agent(t)
    defer cleanup()
    test_agent_lifetime(t, agent)
}

function test_agent_lifetime(t: &testing::T, agent: Agent) {
    for key_type in ([string]) { "rsa", "ecdsa", "ed25519" } {
        let mutable err = agent.add(AddedKey { private_key: test_private_keys[key_type], comment: "comment", lifetime_secs: 1 })
        if err != nil {
            t.fatalf("add: %v", err)
        }
        let cert = &ssh::Certificate { key: test_public_keys[key_type], valid_principals: ([string]) { "gopher1" }, valid_before: ssh::CERT_TIME_INFINITY, cert_type: ssh::USER_CERT }
        cert.sign_cert(rand::reader, test_signers[key_type])
        err = agent.add(AddedKey { private_key: test_private_keys[key_type], certificate: cert, comment: "comment", lifetime_secs: 1 })
        if err != nil {
            t.fatalf("add: %v", err)
        }
    }
    time::sleep(1100 * time::MILLISECOND)
    {
        let (keys, mutable err_1) = agent.list()
        if err_1 != nil {
            t.errorf("List: %v", err_1)
        } else if keys.length() != 0 {
            t.errorf("Want 0 keys, got %v", keys.length())
        }
    }
}

struct KeyringExtended {
    private &Keyring,
}

export function (r: &KeyringExtended).extension(extension_type: string, contents: [byte]) -> ([byte], Error) {
    if extension_type != "my-extension@example.com" {
        return (([byte]) { AGENT_EXTENSION_FAILURE }, nil)
    }
    return (([byte]) { AGENT_SUCCESS }.extend(contents), nil)
}

export function test_agent_extensions(t: &testing::T) {
    let (mutable agent, _, mutable cleanup) = start_open_ssh_agent(t)
    defer cleanup()
    let (_, mutable err) = agent.extension("my-extension@example.com", ([byte]) { 0x00, 0x01, 0x02 })
    if err == nil {
        t.fatal("should have gotten agent extension failure")
    }
    (agent, cleanup) = start_agent(t, &KeyringExtended {})
    defer cleanup()
    let (result, _tmp) = agent.extension("my-extension@example.com", ([byte]) { 0x00, 0x01, 0x02 })
    err = _tmp
    if err != nil {
        t.fatalf("agent extension failure: %v", err)
    }
    if (result.length() != 4) or not bytes::equal(result, ([byte]) { AGENT_SUCCESS, 0x00, 0x01, 0x02 }) {
        t.fatalf("agent extension result invalid: %v", result)
    }
    (_, err) = agent.extension("bad-extension@example.com", ([byte]) { 0x00, 0x01, 0x02 })
    if err == nil {
        t.fatal("should have gotten agent extension failure")
    }
}

// capturingAgent records the AddedKey observed on the server side of the
// agent protocol. It forwards to a keyring with constraint fields stripped,
// so the keyring's own rejection of unsupported constraints does not
// interfere with what this test is measuring: the client-side wire
// serialization of ConstraintExtensions.
struct CapturingAgent {
    export Agent,
    last_add: AddedKey,
}

function new_capturing_agent() -> &CapturingAgent {
    return &CapturingAgent { Agent: new_keyring() }
}

export function (mutable a: &CapturingAgent).add(key: AddedKey) -> Error {
    a.last_add = key
    let mutable stripped = key
    stripped.constraint_extensions = nil
    stripped.confirm_before_use = false
    return a.Agent.add(stripped)
}

// TestAddConstraintExtensionsWireFormat verifies that client.Add serializes
// ConstraintExtensions into the SSH_AGENTC_ADD_IDENTITY payload and the
// server deserializes them back into the AddedKey delivered to the backend.
// Regressions in the client marshal loop (missing, swapped fields, wrong
// framing) would be invisible to a keyring-based rejection test, which
// signals only "extensions were present", not "the right ones arrived".
export function test_add_constraint_extensions_wire_format(t: &testing::T) {
    let capturing = new_capturing_agent()
    let (client, cleanup) = start_agent(t, capturing)
    defer cleanup()
    let constraints = ([ConstraintExtension]) { ConstraintExtension { extension_name: "ext-one@example.com", extension_details: ("details-one" as [byte]) }, ConstraintExtension { extension_name: "ext-two@example.com", extension_details: ("\x00\x01\x02\xff" as [byte]) } }
    {
        let err = client.add(AddedKey { private_key: test_private_keys["rsa"], comment: "wire-format-test", constraint_extensions: constraints })
        if err != nil {
            t.fatalf("client.Add: %v", err)
        }
    }
    let got = capturing.last_add.constraint_extensions
    if got.length() != constraints.length() {
        t.fatalf("server received %d extensions, want %d", got.length(), constraints.length())
    }
    for (i, want) in constraints {
        if got[i].extension_name != want.extension_name {
            t.errorf("extension[%d] name: got %q, want %q", i, got[i].extension_name, want.extension_name)
        }
        if not bytes::equal(got[i].extension_details, want.extension_details) {
            t.errorf("extension[%d] details: got %x, want %x", i, got[i].extension_details, want.extension_details)
        }
    }
}

export function test_add_rejects_short_ed25519_key(t: &testing::T) {
    let short = (([byte])::with_length(16) as ed25519::PrivateKey)
    let empty_cert = &ssh::Certificate {}
    let cases = ([struct { name: string, add: AddedKey }]) { struct { name: string, add: AddedKey } { name: "insertKey value", add: AddedKey { private_key: short } }, struct { name: string, add: AddedKey } { name: "insertKey pointer", add: AddedKey { private_key: &short } }, struct { name: string, add: AddedKey } { name: "insertCert value", add: AddedKey { private_key: short, certificate: empty_cert } }, struct { name: string, add: AddedKey } { name: "insertCert pointer", add: AddedKey { private_key: &short, certificate: empty_cert } } }
    for tc in cases {
        t.run(tc.name, function(t_1: &testing::T) {
            let (client, cleanup) = start_keyring_agent(t_1)
            defer cleanup()
            let err = client.add(tc.add)
            if err == nil {
                t_1.fatal("Add accepted ed25519 key shorter than 64 bytes")
            }
            if not strings::contains(err.error(), "bad ED25519 key size") {
                t_1.errorf("got error %q, want substring %q", err.error(), "bad ED25519 key size")
            }
        })
    }
}
