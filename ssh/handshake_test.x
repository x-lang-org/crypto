// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import bytes
import crypto.rand
import errors
import fmt
import io
import net
import reflect
import runtime
import strings
import sync
import sync.atomic
import testing
import time

struct TestChecker {
    calls: [string],
}

export function (mutable t: &TestChecker).check(dial_addr: string, addr: net::Addr, key: PublicKey) -> Error {
    if dial_addr == "bad" {
        return fmt::errorf("dialAddr is bad")
    }
    {
        let (tcp_addr, ok) = try_as<&net::TCPAddr>(addr)
        if not ok or (tcp_addr == nil) {
            return fmt::errorf("testChecker: got %T want *net.TCPAddr", addr)
        }
    }
    t.calls = t.calls.appending(fmt::sprintf("%s %v %s %x", dial_addr, addr, key.type(), key.marshal()))
    return nil
}

// netPipe is analogous to net.Pipe, but it uses a real net.Conn, and
// therefore is buffered (net.Pipe deadlocks if both sides start with
// a write.)
function net_pipe() -> (net::Conn, net::Conn, Error) {
    let (mutable listener, mutable err) = net::listen("tcp", "127.0.0.1:0")
    if err != nil {
        (listener, err) = net::listen("tcp", "[::1]:0")
        if err != nil {
            return (nil, nil, err)
        }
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

// noiseTransport inserts ignore messages to check that the read loop
// and the key exchange filters out these messages.
struct NoiseTransport {
    private KeyingTransport,
}

function (t: &NoiseTransport).write_packet(p: [byte]) -> Error {
    let ignore = ([byte]) { MSG_IGNORE }
    {
        let err = t.KeyingTransport.write_packet(ignore)
        if err != nil {
            return err
        }
    }
    let debug = ([byte]) { MSG_DEBUG, 1, 2, 3 }
    {
        let err_1 = t.KeyingTransport.write_packet(debug)
        if err_1 != nil {
            return err_1
        }
    }
    return t.KeyingTransport.write_packet(p)
}

function add_noise_transport(t: KeyingTransport) -> KeyingTransport {
    return &NoiseTransport { KeyingTransport: t }
}

// handshakePair creates two handshakeTransports connected with each
// other. If the noise argument is true, both transports will try to
// confuse the other side by sending ignore and debug messages.
function handshake_pair(client_conf: &ClientConfig, addr: string, noise: boolean) -> (&HandshakeTransport, &HandshakeTransport, Error) {
    return handshake_pair_with_host_keys(client_conf, addr, noise, test_signers["ecdsa"], test_signers["rsa"])
}

function handshake_pair_with_host_keys(client_conf: &ClientConfig, addr: string, noise: boolean, host_keys: [Signer]...) -> (&HandshakeTransport, &HandshakeTransport, Error) {
    let mutable client: &HandshakeTransport = nil
    _ = client
    let mutable server: &HandshakeTransport = nil
    _ = server
    let mutable err: Error = nil
    _ = err
    let (a, b, _tmp) = net_pipe()
    err = _tmp
    if err != nil {
        return (nil, nil, err)
    }
    let mutable tr_c: KeyingTransport = nil
    let mutable tr_s: KeyingTransport = nil
    tr_c = new_transport(a, rand::reader, true)
    tr_s = new_transport(b, rand::reader, false)
    if noise {
        tr_c = add_noise_transport(tr_c)
        tr_s = add_noise_transport(tr_s)
    }
    client_conf.set_defaults()
    let v = ("version" as [byte])
    client = new_client_transport(tr_c, v, v, client_conf, addr, a.remote_addr())
    let server_conf = &ServerConfig {}
    for k in host_keys {
        server_conf.add_host_key(k)
    }
    server_conf.set_defaults()
    server = new_server_transport(tr_s, v, v, server_conf)
    {
        let mutable err_1 = server.wait_session()
        if err_1 != nil {
            return (nil, nil, fmt::errorf("server.waitSession: %v", err_1))
        }
    }
    {
        let mutable err_2 = client.wait_session()
        if err_2 != nil {
            return (nil, nil, fmt::errorf("client.waitSession: %v", err_2))
        }
    }
    return (client, server, nil)
}

export function test_handshake_basic(t: &testing::T) {
    if runtime::GOOS == "plan9" {
        t.skip("see golang.org/issue/7237")
    }
    let mutable checker = new_sync_signer(test_signers["ecdsa"])
    checker.wait_call = Channel<integer>::new(10)
    checker.wait_call.send(1)
    let (tr_c, tr_s, err) = handshake_pair_with_host_keys(&ClientConfig { host_key_callback: insecure_ignore_host_key() }, "addr", false, checker)
    if err != nil {
        t.fatalf("handshakePair: %v", err)
    }
    defer tr_c.close()
    defer tr_s.close()
    checker.called.receive()
    let client_done = Channel<integer>::new(0)
    let mutable got_half = Channel<integer>::new(0)
    const N = 20
    let mutable error_ch = Channel<Error>::new(1)
    concurrently { function() {
        defer close(client_done)
        {
            let mutable i = 0
            while i < N {
                let p = ([byte]) { MSG_REQUEST_SUCCESS, (i as byte) }
                {
                    let err_1 = tr_c.write_packet(p)
                    if err_1 != nil {
                        error_ch.send(err_1)
                        tr_c.close()
                        return
                    }
                }
                if (i % 10) == 5 {
                    got_half.receive()
                    tr_c.request_key_exchange()
                    checker.called.receive()
                }
                if (i % 10) == 7 {
                    checker.wait_call.send(1)
                }
                i += 1
            }
        }
        error_ch.send(nil)
    }() }
    let mutable i_1 = 0
    while i_1 < N {
        let (p_1, err_2) = tr_s.read_packet()
        if (err_2 != nil) and (err_2 != io::eof) {
            t.fatalf("server error: %v", err_2)
        }
        if (i_1 % 10) == 5 {
            got_half.send(1)
        }
        let want = ([byte]) { MSG_REQUEST_SUCCESS, (i_1 as byte) }
        if not bytes::equal(p_1, want) {
            t.errorf("message %d: got %v, want %v", i_1, p_1, want)
        }
        i_1 += 1
    }
    client_done.receive()
    {
        let err_3 = error_ch.receive()
        if err_3 != nil {
            t.fatalf("sendPacket: %v", err_3)
        }
    }
    if i_1 != N {
        t.errorf("received %d messages, want 10.", i_1)
    }
    close(checker.called)
    {
        let (_, ok) = checker.called.receive()
        if ok {
            t.fatalf("got another host key signatures after 2 handshakes")
        }
    }
}

export function test_force_first_kex(t: &testing::T) {
    let checker = &TestChecker {}
    let client_conf = &ClientConfig { host_key_callback: checker.check }
    let (a, b, err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    let mutable tr_c: KeyingTransport = nil
    let mutable tr_s: KeyingTransport = nil
    tr_c = new_transport(a, rand::reader, true)
    tr_c.write_packet(marshal(&ServiceRequestMsg { service: SERVICE_USER_AUTH }))
    tr_s = new_transport(b, rand::reader, false)
    client_conf.set_defaults()
    let v = ("version" as [byte])
    let client = new_client_transport(tr_c, v, v, client_conf, "addr", a.remote_addr())
    let server_conf = &ServerConfig {}
    server_conf.add_host_key(test_signers["ecdsa"])
    server_conf.add_host_key(test_signers["rsa"])
    server_conf.set_defaults()
    let server = new_server_transport(tr_s, v, v, server_conf)
    defer client.close()
    defer server.close()
    {
        let err_1 = server.wait_session()
        if err_1 == nil {
            t.errorf("server first kex init should reject unexpected packet")
        }
    }
}

export function test_handshake_auto_rekey_write(t: &testing::T) {
    let checker = new_sync_signer(test_signers["ecdsa"])
    let mutable client_conf = &ClientConfig { host_key_callback: insecure_ignore_host_key() }
    client_conf.rekey_threshold = 500
    let (tr_c, tr_s, err) = handshake_pair_with_host_keys(client_conf, "addr", false, checker)
    if err != nil {
        t.fatalf("handshakePair: %v", err)
    }
    defer tr_c.close()
    defer tr_s.close()
    let mutable input = ([byte])::with_length(251)
    input[0] = MSG_REQUEST_SUCCESS
    let done = Channel<integer>::new(1)
    const NUM_PACKET = 5
    concurrently { function() {
        defer close(done)
        let mutable j = 0
        while j < NUM_PACKET {
            {
                let (p, err_1) = tr_s.read_packet()
                if err_1 != nil {
                    break
                } else if not bytes::equal(input, p) {
                    t.errorf("got packet type %d, want %d", p[0], input[0])
                }
            }
            j += 1
        }
        if j != NUM_PACKET {
            t.errorf("got %d, want 5 messages", j)
        }
    }() }
    checker.called.receive()
    {
        let mutable i = 0
        while i < NUM_PACKET {
            let p_1 = ([byte])::with_length(input.length())
            p_1.copy_from(input)
            {
                let err_2 = tr_c.write_packet(p_1)
                if err_2 != nil {
                    t.errorf("writePacket: %v", err_2)
                }
            }
            if i == 2 {
                checker.called.receive()
            }
            i += 1
        }
    }
    done.receive()
}

struct SyncChecker {
    wait_call: Channel<integer>,
    called: Channel<integer>,
}

export function (mutable c: &SyncChecker).check(dial_addr: string, addr: net::Addr, key: PublicKey) -> Error {
    c.called.send(1)
    if c.wait_call != nil {
        c.wait_call.receive()
    }
    return nil
}

// syncSigner sends on the called channel for each signature and, if
// waitCall is not nil, waits to receive from it before signing.
struct SyncSigner {
    export AlgorithmSigner,
    called: Channel<integer>,
    wait_call: Channel<integer>,
}

function new_sync_signer(s: Signer) -> &SyncSigner {
    return &SyncSigner { AlgorithmSigner: assert_as<AlgorithmSigner>(s), called: Channel<integer>::new(10) }
}

function (mutable s: &SyncSigner).wait_1() {
    s.called.send(1)
    if s.wait_call != nil {
        s.wait_call.receive()
    }
}

export function (s: &SyncSigner).sign(rand_1: io::Reader, data: [byte]) -> (&Signature, Error) {
    s.wait_1()
    return s.AlgorithmSigner.sign(rand_1, data)
}

export function (s: &SyncSigner).sign_with_algorithm(rand_1: io::Reader, data: [byte], algorithm: string) -> (&Signature, Error) {
    s.wait_1()
    return s.AlgorithmSigner.sign_with_algorithm(rand_1, data, algorithm)
}

export function test_handshake_auto_rekey_read(t: &testing::T) {
    let sync_1 = &SyncChecker { called: Channel<integer>::new(2), wait_call: nil }
    let mutable client_conf = &ClientConfig { host_key_callback: sync_1.check }
    client_conf.rekey_threshold = 500
    let (tr_c, tr_s, err) = handshake_pair(client_conf, "addr", false)
    if err != nil {
        t.fatalf("handshakePair: %v", err)
    }
    defer tr_c.close()
    defer tr_s.close()
    let mutable packet = ([byte])::with_length(501)
    packet[0] = MSG_REQUEST_SUCCESS
    {
        let err_1 = tr_s.write_packet(packet)
        if err_1 != nil {
            t.fatalf("writePacket: %v", err_1)
        }
    }
    let mutable error_ch = Channel<Error>::new(1)
    concurrently { function() {
        let (_, err_2) = tr_c.read_packet()
        error_ch.send(err_2)
    }() }
    {
        let err_3 = error_ch.receive()
        if err_3 != nil {
            t.fatalf("readPacket(client): %v", err_3)
        }
    }
    sync_1.called.receive()
}

struct RenewableHostCertSigner {
    export AlgorithmSigner,
    cert: atomic::Pointer<Certificate>,
}

export function (s: &RenewableHostCertSigner).public_key() -> PublicKey {
    return s.cert.load()
}

function new_test_host_cert(t: &testing::T, serial: uint64, valid_before: uint64) -> &Certificate {
    t.helper()
    let cert = &Certificate { key: test_public_keys["ecdsa"], serial: serial, cert_type: HOST_CERT, valid_principals: ([string]) { "host.example.com" }, valid_before: valid_before }
    {
        let err = cert.sign_cert(rand::reader, test_signers["ed25519"])
        if err != nil {
            t.fatalf("SignCert: %v", err)
        }
    }
    return cert
}

function rekey_host_cert_pair(t: &testing::T, host_cert: &Certificate) -> (&HandshakeTransport, &HandshakeTransport, &SyncSigner, &RenewableHostCertSigner, &atomic::Int64, &atomic::Int64) {
    let mutable tr_c: &HandshakeTransport = nil
    _ = tr_c
    let mutable tr_s: &HandshakeTransport = nil
    _ = tr_s
    let mutable signer: &SyncSigner = nil
    _ = signer
    let mutable host_cert_signer: &RenewableHostCertSigner = nil
    _ = host_cert_signer
    let mutable now: &atomic::Int64 = nil
    _ = now
    let mutable calls: &atomic::Int64 = nil
    _ = calls
    t.helper()
    now = &atomic::Int64 {}
    now.store(1000)
    calls = &atomic::Int64 {}
    let checker = &CertChecker { is_host_authority: function(auth: PublicKey, address: string) -> boolean {
        return bytes::equal(auth.marshal(), test_public_keys["ed25519"].marshal())
    }, clock: function() -> time::Time {
        return time::unix(now.load(), 0)
    } }
    let client_conf = &ClientConfig { host_key_callback: function(hostname: string, remote: net::Addr, key: PublicKey) -> Error {
        calls.add(1)
        return checker.check_host_key(hostname, remote, key)
    } }
    host_cert_signer = &RenewableHostCertSigner { AlgorithmSigner: assert_as<AlgorithmSigner>(test_signers["ecdsa"]) }
    host_cert_signer.cert.store(host_cert)
    signer = new_sync_signer(host_cert_signer)
    let (_tmp, _tmp_1, err) = handshake_pair_with_host_keys(client_conf, "host.example.com:22", false, signer)
    tr_c = _tmp
    tr_s = _tmp_1
    if err != nil {
        t.fatalf("handshakePair: %v", err)
    }
    t.cleanup(function() {
        tr_c.close()
        tr_s.close()
    })
    signer.called.receive()
    {
        let (_, err_1) = tr_c.read_packet()
        if err_1 != nil {
            t.fatalf("readPacket: %v", err_1)
        }
    }
    return (tr_c, tr_s, signer, host_cert_signer, now, calls)
}

function rekey(tr_c: &HandshakeTransport, tr_s: &HandshakeTransport, signer: &SyncSigner) -> Error {
    tr_c.request_key_exchange()
    signer.called.receive()
    {
        let err = tr_s.write_packet(([byte]) { MSG_REQUEST_SUCCESS })
        if err != nil {
            return err
        }
    }
    let (_, err_1) = tr_c.read_packet()
    return err_1
}

export function test_handshake_rekey_accepted_host_key(t: &testing::T) {
    let (tr_c, tr_s, signer, _, now, calls) = rekey_host_cert_pair(t, new_test_host_cert(t, 1, 2000))
    now.store(3000)
    {
        let err = rekey(tr_c, tr_s, signer)
        if err != nil {
            t.fatalf("rekey with the accepted host key: %v", err)
        }
    }
    {
        let n = calls.load()
        if n != 1 {
            t.errorf("host key callback called %d times, want 1", n)
        }
    }
}

export function test_handshake_rekey_changed_host_key(t: &testing::T) {
    let (tr_c, tr_s, signer, host_cert_signer, _, calls) = rekey_host_cert_pair(t, new_test_host_cert(t, 1, 2000))
    host_cert_signer.cert.store(new_test_host_cert(t, 2, 2000))
    {
        let err = rekey(tr_c, tr_s, signer)
        if err != nil {
            t.fatalf("rekey with a renewed host certificate: %v", err)
        }
    }
    {
        let n = calls.load()
        if n != 2 {
            t.errorf("host key callback called %d times, want 2", n)
        }
    }
    host_cert_signer.cert.store(new_test_host_cert(t, 3, 500))
    {
        let err_1 = rekey(tr_c, tr_s, signer)
        if err_1 == nil {
            t.fatal("rekey with an expired host certificate succeeded")
        }
    }
    {
        let n_1 = calls.load()
        if n_1 != 3 {
            t.errorf("host key callback called %d times, want 3", n_1)
        }
    }
}

// errorKeyingTransport generates errors after a given number of
// read/write operations.
struct ErrorKeyingTransport {
    private PacketConn,
    read_left: integer,
    write_left: integer,
}

function (n: &ErrorKeyingTransport).prepare_key_change(_: &NegotiatedAlgorithms, _: &KexResult) -> Error {
    return nil
}

function (n: &ErrorKeyingTransport).get_session_id() -> [byte] {
    return nil
}

function (mutable n: &ErrorKeyingTransport).write_packet(packet: [byte]) -> Error {
    if n.write_left == 0 {
        n.close()
        return errors::new("barf")
    }
    n.write_left -= 1
    return n.PacketConn.write_packet(packet)
}

function (mutable n: &ErrorKeyingTransport).read_packet() -> ([byte], Error) {
    if n.read_left == 0 {
        n.close()
        return (nil, errors::new("barf"))
    }
    n.read_left -= 1
    return n.PacketConn.read_packet()
}

function (n: &ErrorKeyingTransport).set_strict_mode() -> Error {
    return nil
}

function (n: &ErrorKeyingTransport).set_initial_kex_done() {
}

export function test_handshake_error_handling_read(t: &testing::T) {
    {
        let mutable i = 0
        while i < 20 {
            test_handshake_error_handling_n(t, i, -1, false)
            i += 1
        }
    }
}

export function test_handshake_error_handling_write(t: &testing::T) {
    {
        let mutable i = 0
        while i < 20 {
            test_handshake_error_handling_n(t, -1, i, false)
            i += 1
        }
    }
}

export function test_handshake_error_handling_read_coupled(t: &testing::T) {
    {
        let mutable i = 0
        while i < 20 {
            test_handshake_error_handling_n(t, i, -1, true)
            i += 1
        }
    }
}

export function test_handshake_error_handling_write_coupled(t: &testing::T) {
    {
        let mutable i = 0
        while i < 20 {
            test_handshake_error_handling_n(t, -1, i, true)
            i += 1
        }
    }
}

// testHandshakeErrorHandlingN runs handshakes, injecting errors. If
// handshakeTransport deadlocks, the go runtime will detect it and
// panic.
function test_handshake_error_handling_n(t: &testing::T, read_limit: integer, write_limit: integer, coupled: boolean) {
    if ((runtime::GOOS == "js") or (runtime::GOOS == "wasip1")) and (runtime::GOARCH == "wasm") {
        t.skipf("skipping on %s/wasm; see golang.org/issue/32840", runtime::GOOS)
    }
    let msg = marshal(&ServiceRequestMsg { service: strings::repeat("x", (MIN_REKEY_THRESHOLD as integer) / 4) })
    let (a, b) = mem_pipe()
    defer a.close()
    defer b.close()
    let key = test_signers["ecdsa"]
    let server_conf = Config { rekey_threshold: MIN_REKEY_THRESHOLD }
    server_conf.set_defaults()
    let mutable server_conn = new_handshake_transport(&ErrorKeyingTransport { PacketConn: a, read_left: read_limit, write_left: write_limit }, &server_conf, ([byte]) { 'a' }, ([byte]) { 'b' })
    server_conn.host_keys = ([Signer]) { key }
    concurrently { server_conn.read_loop() }
    concurrently { server_conn.kex_loop() }
    let client_conf = Config { rekey_threshold: 10 * MIN_REKEY_THRESHOLD }
    client_conf.set_defaults()
    let mutable client_conn = new_handshake_transport(&ErrorKeyingTransport { PacketConn: b, read_left: -1, write_left: -1 }, &client_conf, ([byte]) { 'a' }, ([byte]) { 'b' })
    client_conn.host_key_algorithms = ([string]) { key.public_key().type() }
    client_conn.host_key_callback = insecure_ignore_host_key()
    concurrently { client_conn.read_loop() }
    concurrently { client_conn.kex_loop() }
    let wg: sync::WaitGroup = sync::WaitGroup {}
    for hs in ([PacketConn]) { server_conn, client_conn } {
        if not coupled {
            wg.add(2)
            concurrently { function(c: PacketConn) {
                    {
                        let mutable i = 0
                        loop {
                            let str = fmt::sprintf("%08x", i) + strings::repeat("x", ((MIN_REKEY_THRESHOLD as integer) / 4) - 8)
                            let err = c.write_packet(marshal(&ServiceRequestMsg { service: str }))
                            if err != nil {
                                break
                            }
                            i += 1
                        }
                    }
                    wg.done()
                    c.close()
                }(hs) }
            concurrently { function(c_1: PacketConn) {
                    loop {
                        let (_, err_1) = c_1.read_packet()
                        if err_1 != nil {
                            break
                        }
                    }
                    wg.done()
                }(hs) }
        } else {
            wg.add(1)
            concurrently { function(c_2: PacketConn) {
                    loop {
                        let (_, err_2) = c_2.read_packet()
                        if err_2 != nil {
                            break
                        }
                        {
                            let err_3 = c_2.write_packet(msg)
                            if err_3 != nil {
                                break
                            }
                        }
                    }
                    wg.done()
                }(hs) }
        }
    }
    wg.wait()
}

export function test_disconnect(t: &testing::T) {
    if runtime::GOOS == "plan9" {
        t.skip("see golang.org/issue/7237")
    }
    let checker = &TestChecker {}
    let (tr_c, tr_s, mutable err) = handshake_pair(&ClientConfig { host_key_callback: checker.check }, "addr", false)
    if err != nil {
        t.fatalf("handshakePair: %v", err)
    }
    defer tr_c.close()
    defer tr_s.close()
    tr_c.write_packet(([byte]) { MSG_REQUEST_SUCCESS, 0, 0 })
    let err_msg = &DisconnectMsg { reason: 42, message: "such is life" }
    tr_c.write_packet(marshal(err_msg))
    tr_c.write_packet(([byte]) { MSG_REQUEST_SUCCESS, 0, 0 })
    let (packet, _tmp) = tr_s.read_packet()
    err = _tmp
    if err != nil {
        t.fatalf("readPacket 1: %v", err)
    }
    if packet[0] != MSG_REQUEST_SUCCESS {
        t.errorf("got packet %v, want packet type %d", packet, MSG_REQUEST_SUCCESS)
    }
    (_, err) = tr_s.read_packet()
    if err == nil {
        t.errorf("readPacket 2 succeeded")
    } else if not reflect::deep_equal(err, err_msg) {
        t.errorf("got error %#v, want %#v", err, err_msg)
    }
    (_, err) = tr_s.read_packet()
    if err == nil {
        t.errorf("readPacket 3 succeeded")
    }
}

struct MockKeyingTransport {
    private PacketConn,
    kex_init_allowed: Channel<struct {}>,
    kex_init_sent: Channel<struct {}>,
}

function (n: &MockKeyingTransport).prepare_key_change(_: &NegotiatedAlgorithms, _: &KexResult) -> Error {
    return nil
}

function (mutable n: &MockKeyingTransport).write_packet(packet: [byte]) -> Error {
    if packet[0] == MSG_KEX_INIT {
        n.kex_init_allowed.receive()
        n.kex_init_sent.send(struct {} {})
    }
    return n.PacketConn.write_packet(packet)
}

function (n: &MockKeyingTransport).read_packet() -> ([byte], Error) {
    return n.PacketConn.read_packet()
}

function (n: &MockKeyingTransport).set_strict_mode() -> Error {
    return nil
}

function (n: &MockKeyingTransport).set_initial_kex_done() {
}

export function test_handshake_pending_packets_wait(t: &testing::T) {
    let (a, b) = mem_pipe()
    let mutable tr_s = &MockKeyingTransport { PacketConn: a, kex_init_allowed: Channel<struct {}>::new(2), kex_init_sent: Channel<struct {}>::new(2) }
    tr_s.kex_init_allowed.send(struct {} {})
    let mutable tr_c = &MockKeyingTransport { PacketConn: b, kex_init_allowed: Channel<struct {}>::new(2), kex_init_sent: Channel<struct {}>::new(2) }
    tr_c.kex_init_allowed.send(struct {} {})
    let client_conf = &ClientConfig { host_key_callback: insecure_ignore_host_key() }
    client_conf.set_defaults()
    let v = ("version" as [byte])
    let client = new_client_transport(tr_c, v, v, client_conf, "addr", nil)
    let server_conf = &ServerConfig {}
    server_conf.add_host_key(test_signers["ecdsa"])
    server_conf.add_host_key(test_signers["rsa"])
    server_conf.set_defaults()
    let server = new_server_transport(tr_s, v, v, server_conf)
    {
        let err = server.wait_session()
        if err != nil {
            t.fatalf("server.waitSession: %v", err)
        }
    }
    {
        let err_1 = client.wait_session()
        if err_1 != nil {
            t.fatalf("client.waitSession: %v", err_1)
        }
    }
    tr_c.kex_init_sent.receive()
    tr_s.kex_init_sent.receive()
    tr_s.kex_init_allowed.send(struct {} {})
    server.request_key_exchange()
    tr_s.kex_init_sent.receive()
    {
        let mutable i = 0
        while i < MAX_PENDING_PACKETS {
            let p = ([byte]) { MSG_REQUEST_SUCCESS, (i as byte) }
            {
                let err_2 = server.write_packet(p)
                if err_2 != nil {
                    t.errorf("unexpected write error: %v", err_2)
                }
            }
            i += 1
        }
    }
    server.mu.lock()
    if server.pending_packets.length() != MAX_PENDING_PACKETS {
        t.errorf("unexpected pending packets size; got: %d, want: %d", server.pending_packets.length(), MAX_PENDING_PACKETS)
    }
    server.mu.unlock()
    let write_done = Channel<struct {}>::new()
    concurrently { function() {
        defer close(write_done)
        let p_1 = ([byte]) { MSG_REQUEST_SUCCESS, (65 as byte) }
        let err_3 = server.write_packet(p_1)
        if err_3 != nil {
            t.errorf("unexpected write error: %v", err_3)
        }
    }() }
    let read_done = Channel<boolean>::new()
    concurrently { function() {
        defer close(read_done)
        loop {
            {
                let (_, err_4) = client.read_packet()
                if err_4 != nil {
                    if err_4 != io::eof {
                        t.errorf("unexpected read error: %v", err_4)
                    }
                    break
                }
            }
        }
    }() }
    tr_c.kex_init_allowed.send(struct {} {})
    tr_c.kex_init_sent.receive()
    write_done.receive()
    client.close()
    read_done.receive()
    server.close()
}

export function test_handshake_pending_packets_error(t: &testing::T) {
    let (a, b) = mem_pipe()
    let mutable tr_s = &MockKeyingTransport { PacketConn: a, kex_init_allowed: Channel<struct {}>::new(2), kex_init_sent: Channel<struct {}>::new(2) }
    tr_s.kex_init_allowed.send(struct {} {})
    let mutable tr_c = &MockKeyingTransport { PacketConn: b, kex_init_allowed: Channel<struct {}>::new(2), kex_init_sent: Channel<struct {}>::new(2) }
    tr_c.kex_init_allowed.send(struct {} {})
    let client_conf = &ClientConfig { host_key_callback: insecure_ignore_host_key() }
    client_conf.set_defaults()
    let v = ("version" as [byte])
    let client = new_client_transport(tr_c, v, v, client_conf, "addr", nil)
    let server_conf = &ServerConfig {}
    server_conf.add_host_key(test_signers["ecdsa"])
    server_conf.add_host_key(test_signers["rsa"])
    server_conf.set_defaults()
    let server = new_server_transport(tr_s, v, v, server_conf)
    {
        let err = server.wait_session()
        if err != nil {
            t.fatalf("server.waitSession: %v", err)
        }
    }
    {
        let err_1 = client.wait_session()
        if err_1 != nil {
            t.fatalf("client.waitSession: %v", err_1)
        }
    }
    tr_c.kex_init_sent.receive()
    tr_s.kex_init_sent.receive()
    tr_s.kex_init_allowed.send(struct {} {})
    server.request_key_exchange()
    tr_s.kex_init_sent.receive()
    {
        let mutable i = 0
        while i < MAX_PENDING_PACKETS {
            let p = ([byte]) { MSG_REQUEST_SUCCESS, (i as byte) }
            {
                let err_2 = server.write_packet(p)
                if err_2 != nil {
                    t.errorf("unexpected write error: %v", err_2)
                }
            }
            i += 1
        }
    }
    let write_done = Channel<struct {}>::new()
    concurrently { function() {
        defer close(write_done)
        let p_1 = ([byte]) { MSG_REQUEST_SUCCESS, (65 as byte) }
        let err_3 = server.write_packet(p_1)
        if err_3 != io::eof {
            t.errorf("unexpected write error: %v", err_3)
        }
    }() }
    let read_done = Channel<boolean>::new()
    concurrently { function() {
        defer close(read_done)
        loop {
            {
                let (_, err_4) = client.read_packet()
                if err_4 != nil {
                    if err_4 != io::eof {
                        t.errorf("unexpected read error: %v", err_4)
                    }
                    break
                }
            }
        }
    }() }
    server.close()
    write_done.receive()
    tr_c.kex_init_allowed.send(struct {} {})
    client.close()
    read_done.receive()
}

export function test_handshake_rekey_default(t: &testing::T) {
    let client_conf = &ClientConfig { Config: Config { ciphers: ([string]) { CIPHER_AES128_CTR } }, host_key_callback: insecure_ignore_host_key() }
    let (tr_c, tr_s, err) = handshake_pair(client_conf, "addr", false)
    if err != nil {
        t.fatalf("handshakePair: %v", err)
    }
    defer tr_c.close()
    defer tr_s.close()
    tr_c.write_packet(([byte]) { MSG_REQUEST_SUCCESS, 0, 0 })
    tr_c.close()
    let rgb = (1024 + tr_c.read_bytes_left) >> 30
    let wgb = (1024 + tr_c.write_bytes_left) >> 30
    if rgb != 64 {
        t.errorf("got rekey after %dG read, want 64G", rgb)
    }
    if wgb != 64 {
        t.errorf("got rekey after %dG write, want 64G", wgb)
    }
}

export function test_handshake_aead_cipher_no_mac(t: &testing::T) {
    for cipher in ([string]) { CIPHER_CHA_CHA20_POLY1305, CIPHER_AES128_GCM } {
        let checker = &SyncChecker { called: Channel<integer>::new(1) }
        let client_conf = &ClientConfig { Config: Config { ciphers: ([string]) { cipher }, ma_cs: ([string])::with_length(0) }, host_key_callback: checker.check }
        let (tr_c, tr_s, err) = handshake_pair(client_conf, "addr", false)
        if err != nil {
            t.fatalf("handshakePair: %v", err)
        }
        defer tr_c.close()
        defer tr_s.close()
        checker.called.receive()
    }
}

// TestNoSHA2Support tests a host key Signer that is not an AlgorithmSigner and
// therefore can't do SHA-2 signatures. Ensures the server does not advertise
// support for them in this case.
export function test_no_sha2_support(t: &testing::T) {
    let (c1, c2, err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let server_conf = &ServerConfig { password_callback: function(conn: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
        return (&Permissions {}, nil)
    } }
    server_conf.add_host_key(&LegacyRSASigner { Signer: test_signers["rsa"] })
    concurrently { function() {
        let (_, _, _, err_1) = new_server_conn(c1, server_conf)
        if err_1 != nil {
            t.error(err_1)
        }
    }() }
    let client_conf = &ClientConfig { user: "test", auth: ([AuthMethod]) { password("testpw") }, host_key_callback: fixed_host_key(test_signers["rsa"].public_key()) }
    {
        let (_, _, _, err_2) = new_client_conn(c2, "", client_conf)
        if err_2 != nil {
            t.fatal(err_2)
        }
    }
}

export function test_multi_algo_signer_handshake(t: &testing::T) {
    let (algorithm_signer, ok) = try_as<AlgorithmSigner>(test_signers["rsa"])
    if not ok {
        t.fatal("rsa test signer does not implement the AlgorithmSigner interface")
    }
    let (multi_algo_signer, mutable err) = new_signer_with_algorithms(algorithm_signer, ([string]) { KEY_ALGO_RSASHA256, KEY_ALGO_RSASHA512 })
    if err != nil {
        t.fatalf("unable to create multi algorithm signer: %v", err)
    }
    let (c1, c2, _tmp) = net_pipe()
    err = _tmp
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let server_conf = &ServerConfig { password_callback: function(conn: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
        return (&Permissions {}, nil)
    } }
    server_conf.add_host_key(multi_algo_signer)
    concurrently { new_server_conn(c1, server_conf) }
    let client_conf = &ClientConfig { user: "test", auth: ([AuthMethod]) { password("testpw") }, host_key_callback: fixed_host_key(test_signers["rsa"].public_key()), host_key_algorithms: ([string]) { KEY_ALGO_RSASHA512 } }
    {
        let (_, _, _, mutable err_1) = new_client_conn(c2, "", client_conf)
        if err_1 != nil {
            t.fatal(err_1)
        }
    }
}

export function test_multi_algo_signer_no_common_host_key_algo(t: &testing::T) {
    let (algorithm_signer, ok) = try_as<AlgorithmSigner>(test_signers["rsa"])
    if not ok {
        t.fatal("rsa test signer does not implement the AlgorithmSigner interface")
    }
    let (multi_algo_signer, mutable err) = new_signer_with_algorithms(algorithm_signer, ([string]) { KEY_ALGO_RSASHA256, KEY_ALGO_RSASHA512 })
    if err != nil {
        t.fatalf("unable to create multi algorithm signer: %v", err)
    }
    let (c1, c2, _tmp) = net_pipe()
    err = _tmp
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let server_conf = &ServerConfig { password_callback: function(conn: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
        return (&Permissions {}, nil)
    } }
    server_conf.add_host_key(multi_algo_signer)
    concurrently { new_server_conn(c1, server_conf) }
    let client_conf = &ClientConfig { user: "test", auth: ([AuthMethod]) { password("testpw") }, host_key_callback: fixed_host_key(test_signers["rsa"].public_key()), host_key_algorithms: ([string]) { KEY_ALGO_RSA } }
    (_, _, _, err) = new_client_conn(c2, "", client_conf)
    if err == nil {
        t.fatal("succeeded connecting with no common hostkey algorithm")
    }
}

export function test_pick_incompatible_host_key_algo(t: &testing::T) {
    let (algorithm_signer, ok) = try_as<AlgorithmSigner>(test_signers["rsa"])
    if not ok {
        t.fatal("rsa test signer does not implement the AlgorithmSigner interface")
    }
    let (multi_algo_signer, err) = new_signer_with_algorithms(algorithm_signer, ([string]) { KEY_ALGO_RSASHA256, KEY_ALGO_RSASHA512 })
    if err != nil {
        t.fatalf("unable to create multi algorithm signer: %v", err)
    }
    let signer = pick_host_key(([Signer]) { multi_algo_signer }, KEY_ALGO_RSA)
    if signer != nil {
        t.fatal("incompatible signer returned")
    }
}

export function test_strict_kex_reset_seq_first_kex(t: &testing::T) {
    if runtime::GOOS == "plan9" {
        t.skip("see golang.org/issue/7237")
    }
    let mutable checker = &SyncChecker { wait_call: Channel<integer>::new(10), called: Channel<integer>::new(10) }
    checker.wait_call.send(1)
    let (tr_c, tr_s, mutable err) = handshake_pair(&ClientConfig { host_key_callback: checker.check }, "addr", false)
    if err != nil {
        t.fatalf("handshakePair: %v", err)
    }
    checker.called.receive()
    t.cleanup(function() {
        tr_c.close()
        tr_s.close()
    })
    (_, err) = tr_c.read_packet()
    if err != nil {
        t.fatalf("readPacket failed: %s", err)
    }
    tr_c.close()
    tr_s.close()
    if (assert_as<&Transport>(tr_c.conn).reader.seq_num != 2) or (assert_as<&Transport>(tr_c.conn).writer.seq_num != 0) or (assert_as<&Transport>(tr_s.conn).reader.seq_num != 1) or (assert_as<&Transport>(tr_s.conn).writer.seq_num != 1) {
        t.errorf("unexpected sequence counters:\nclient: reader %d (expected 2), writer %d (expected 0)\nserver: reader %d (expected 1), writer %d (expected 1)", assert_as<&Transport>(tr_c.conn).reader.seq_num, assert_as<&Transport>(tr_c.conn).writer.seq_num, assert_as<&Transport>(tr_s.conn).reader.seq_num, assert_as<&Transport>(tr_s.conn).writer.seq_num)
    }
}

export function test_strict_kex_reset_seq_successive_kex(t: &testing::T) {
    if runtime::GOOS == "plan9" {
        t.skip("see golang.org/issue/7237")
    }
    let mutable checker = new_sync_signer(test_signers["ecdsa"])
    checker.wait_call = Channel<integer>::new(10)
    checker.wait_call.send(1)
    let (tr_c, tr_s, mutable err) = handshake_pair_with_host_keys(&ClientConfig { host_key_callback: insecure_ignore_host_key() }, "addr", false, checker)
    if err != nil {
        t.fatalf("handshakePair: %v", err)
    }
    checker.called.receive()
    t.cleanup(function() {
        tr_c.close()
        tr_s.close()
    })
    (_, err) = tr_c.read_packet()
    if err != nil {
        t.fatalf("readPacket failed: %s", err)
    }
    {
        let mutable i = 0
        while i < 5 {
            {
                let mutable err_1 = tr_c.write_packet(([byte]) { MSG_REQUEST_SUCCESS })
                if err_1 != nil {
                    t.fatalf("writePacket failed: %s", err_1)
                }
            }
            {
                let (_, mutable err_2) = tr_s.read_packet()
                if err_2 != nil {
                    t.fatalf("readPacket failed: %s", err_2)
                }
            }
            {
                let mutable err_3 = tr_s.write_packet(([byte]) { MSG_REQUEST_SUCCESS })
                if err_3 != nil {
                    t.fatalf("writePacket failed: %s", err_3)
                }
            }
            {
                let (_, mutable err_4) = tr_c.read_packet()
                if err_4 != nil {
                    t.fatalf("readPacket failed: %s", err_4)
                }
            }
            i += 1
        }
    }
    checker.wait_call.send(1)
    tr_c.request_key_exchange()
    checker.called.receive()
    let dummy_packet = ([byte]) { 99 }
    {
        let mutable err_5 = tr_s.write_packet(dummy_packet)
        if err_5 != nil {
            t.fatalf("writePacket failed: %s", err_5)
        }
    }
    {
        let (p, mutable err_6) = tr_c.read_packet()
        if err_6 != nil {
            t.fatalf("readPacket failed: %s", err_6)
        } else if not bytes::equal(p, dummy_packet) {
            t.fatalf("unexpected packet: got %x, want %x", p, dummy_packet)
        }
    }
    tr_c.close()
    tr_s.close()
    if (assert_as<&Transport>(tr_c.conn).reader.seq_num != 2) or (assert_as<&Transport>(tr_c.conn).writer.seq_num != 0) or (assert_as<&Transport>(tr_s.conn).reader.seq_num != 1) or (assert_as<&Transport>(tr_s.conn).writer.seq_num != 1) {
        t.errorf("unexpected sequence counters:\nclient: reader %d (expected 2), writer %d (expected 0)\nserver: reader %d (expected 1), writer %d (expected 1)", assert_as<&Transport>(tr_c.conn).reader.seq_num, assert_as<&Transport>(tr_c.conn).writer.seq_num, assert_as<&Transport>(tr_s.conn).reader.seq_num, assert_as<&Transport>(tr_s.conn).writer.seq_num)
    }
}

export function test_seq_num_increase(t: &testing::T) {
    if runtime::GOOS == "plan9" {
        t.skip("see golang.org/issue/7237")
    }
    let mutable checker = &SyncChecker { wait_call: Channel<integer>::new(10), called: Channel<integer>::new(10) }
    checker.wait_call.send(1)
    let (tr_c, tr_s, mutable err) = handshake_pair(&ClientConfig { host_key_callback: checker.check }, "addr", false)
    if err != nil {
        t.fatalf("handshakePair: %v", err)
    }
    checker.called.receive()
    t.cleanup(function() {
        tr_c.close()
        tr_s.close()
    })
    (_, err) = tr_c.read_packet()
    if err != nil {
        t.fatalf("readPacket failed: %s", err)
    }
    {
        let mutable i = 0
        while i < 5 {
            {
                let mutable err_1 = tr_c.write_packet(([byte]) { MSG_REQUEST_SUCCESS })
                if err_1 != nil {
                    t.fatalf("writePacket failed: %s", err_1)
                }
            }
            {
                let (_, mutable err_2) = tr_s.read_packet()
                if err_2 != nil {
                    t.fatalf("readPacket failed: %s", err_2)
                }
            }
            {
                let mutable err_3 = tr_s.write_packet(([byte]) { MSG_REQUEST_SUCCESS })
                if err_3 != nil {
                    t.fatalf("writePacket failed: %s", err_3)
                }
            }
            {
                let (_, mutable err_4) = tr_c.read_packet()
                if err_4 != nil {
                    t.fatalf("readPacket failed: %s", err_4)
                }
            }
            i += 1
        }
    }
    tr_c.close()
    tr_s.close()
    if (assert_as<&Transport>(tr_c.conn).reader.seq_num != 7) or (assert_as<&Transport>(tr_c.conn).writer.seq_num != 5) or (assert_as<&Transport>(tr_s.conn).reader.seq_num != 6) or (assert_as<&Transport>(tr_s.conn).writer.seq_num != 6) {
        t.errorf("unexpected sequence counters:\nclient: reader %d (expected 7), writer %d (expected 5)\nserver: reader %d (expected 6), writer %d (expected 6)", assert_as<&Transport>(tr_c.conn).reader.seq_num, assert_as<&Transport>(tr_c.conn).writer.seq_num, assert_as<&Transport>(tr_s.conn).reader.seq_num, assert_as<&Transport>(tr_s.conn).writer.seq_num)
    }
}

export function test_strict_kex_unexpected_msg(t: &testing::T) {
    if runtime::GOOS == "plan9" {
        t.skip("see golang.org/issue/7237")
    }
    let (_, _, mutable err) = handshake_pair(&ClientConfig { host_key_callback: function(hostname: string, remote: net::Addr, key: PublicKey) -> Error {
        return nil
    } }, "addr", true)
    if err == nil {
        t.fatal("handshake should fail when there are unexpected messages during the handshake")
    }
    let (tr_c, tr_s, _tmp) = handshake_pair(&ClientConfig { host_key_callback: function(hostname_1: string, remote_1: net::Addr, key_1: PublicKey) -> Error {
        return nil
    } }, "addr", false)
    err = _tmp
    if err != nil {
        t.fatalf("handshake failed: %s", err)
    }
    {
        let mutable err_1 = tr_c.write_packet(([byte]) { MSG_IGNORE })
        if err_1 != nil {
            t.fatalf("writePacket failed: %s", err_1)
        }
    }
    {
        let mutable err_2 = tr_c.write_packet(([byte]) { MSG_DEBUG })
        if err_2 != nil {
            t.fatalf("writePacket failed: %s", err_2)
        }
    }
    let dummy_packet = ([byte]) { 99 }
    {
        let mutable err_3 = tr_c.write_packet(dummy_packet)
        if err_3 != nil {
            t.fatalf("writePacket failed: %s", err_3)
        }
    }
    {
        let (p, mutable err_4) = tr_s.read_packet()
        if err_4 != nil {
            t.fatalf("readPacket failed: %s", err_4)
        } else if not bytes::equal(p, dummy_packet) {
            t.fatalf("unexpected packet: got %x, want %x", p, dummy_packet)
        }
    }
}

export function test_strict_kex_mixed(t: &testing::T) {
    let (a, b, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe failed: %s", err)
    }
    let mutable tr_c: KeyingTransport = nil
    let mutable tr_s: KeyingTransport = nil
    tr_c = new_transport(a, rand::reader, true)
    tr_s = new_transport(b, rand::reader, false)
    tr_s = add_noise_transport(tr_s)
    let client_conf = &ClientConfig { host_key_callback: function(hostname: string, remote: net::Addr, key: PublicKey) -> Error {
        return nil
    } }
    client_conf.set_defaults()
    let v = ("version" as [byte])
    let client = new_client_transport(tr_c, v, v, client_conf, "addr", a.remote_addr())
    let server_conf = &ServerConfig {}
    server_conf.add_host_key(test_signers["ecdsa"])
    server_conf.add_host_key(test_signers["rsa"])
    server_conf.set_defaults()
    let mutable transport = new_handshake_transport(tr_s, &server_conf.Config, ("version" as [byte]), ("version" as [byte]))
    transport.host_keys = server_conf.host_keys
    transport.public_key_auth_algorithms = server_conf.public_key_auth_algorithms
    let mutable read_one_failure = Channel<Error>::new(1)
    concurrently { function() {
        {
            let (_, err_1) = transport.read_one_packet(true)
            if err_1 != nil {
                read_one_failure.send(err_1)
            }
        }
    }() }
    let msg = &KexInitMsg { kex_algos: transport.config.key_exchanges, ciphers_client_server: transport.config.ciphers, ciphers_server_client: transport.config.ciphers, ma_cs_client_server: transport.config.ma_cs, ma_cs_server_client: transport.config.ma_cs, compression_client_server: supported_compressions, compression_server_client: supported_compressions, server_host_key_algos: ([string]) { KEY_ALGO_RSASHA256, KEY_ALGO_RSASHA512, KEY_ALGO_RSA } }
    let packet = marshal(msg)
    let packet_copy = ([byte])::with_length(packet.length())
    packet_copy.copy_from(packet)
    {
        let mutable err_2 = transport.push_packet(packet_copy)
        if err_2 != nil {
            t.fatalf("pushPacket: %s", err_2)
        }
    }
    transport.sent_init_msg = msg
    transport.sent_init_packet = packet
    {
        let mutable err_3 = transport.get_write_error()
        if err_3 != nil {
            t.fatalf("getWriteError failed: %s", err_3)
        }
    }
    let mutable request: &PendingKex = nil
    wait race {
        err = read_one_failure.receive() => {
            t.fatalf("server readOnePacket failed: %s", err)
        }
        request = transport.start_kex.receive() => {
            break
        }
    }
    {
        let mutable err_4 = transport.enter_key_exchange(request.other_init)
        if err_4 != nil {
            t.fatalf("enterKeyExchange failed: %s", err_4)
        }
    }
    {
        let mutable err_5 = client.wait_session()
        if err_5 != nil {
            t.fatalf("client.waitSession: %v", err_5)
        }
    }
}

export function test_negotiated_algorithms(t: &testing::T) {
    let (c1, c2, err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let mutable server_algorithms: NegotiatedAlgorithms = NegotiatedAlgorithms {}
    let server_conf = &ServerConfig { password_callback: function(conn: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
        {
            let (algorithm_conn, ok) = try_as<AlgorithmsConnMetadata>(conn)
            if ok {
                server_algorithms = algorithm_conn.algorithms()
                return (&Permissions {}, nil)
            }
        }
        return (nil, errors::new("server conn does not implement AlgorithmsConnMetadata"))
    } }
    server_conf.add_host_key(test_signers["rsa"])
    concurrently { new_server_conn(c1, server_conf) }
    let client_conf = &ClientConfig { user: "test", auth: ([AuthMethod]) { password("testpw") }, host_key_callback: fixed_host_key(test_signers["rsa"].public_key()) }
    {
        let (conn_1, _, _, err_1) = new_client_conn(c2, "", client_conf)
        if err_1 != nil {
            t.fatal(err_1)
        } else {
            {
                let (algorithm_conn_1, ok_1) = try_as<AlgorithmsConnMetadata>(conn_1)
                if ok_1 {
                    let client_algorithms = algorithm_conn_1.algorithms()
                    if client_algorithms.host_key == "" {
                        t.fatal("negotiated client host key is empty")
                    }
                    if client_algorithms.key_exchange == "" {
                        t.fatal("negotiated client KEX is empty")
                    }
                    if client_algorithms.read.cipher == "" {
                        t.fatal("negotiated client read cipher is empty")
                    }
                    if client_algorithms.write.cipher == "" {
                        t.fatal("negotiated client write cipher is empty")
                    }
                    if not reflect::deep_equal(client_algorithms, server_algorithms) {
                        t.fatalf("negotiated client algorithms: %+v differs from negotiated server algorithms: %+v", client_algorithms, server_algorithms)
                    }
                } else {
                    t.fatal("client conn does not implement AlgorithmsConnMetadata")
                }
            }
        }
    }
}

// rekeyPair returns a connected client and server. rekey forces a key
// exchange initiated by the client and returns once it has completed on both
// sides.
function rekey_pair(t: &testing::T, mutable client_conf: &ClientConfig) -> (&Client, &ServerConn, () -> unit) {
    let mutable client: &Client = nil
    _ = client
    let mutable server: &ServerConn = nil
    _ = server
    let mutable rekey_1: () -> unit = nil
    _ = rekey_1
    t.helper()
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    t.cleanup(function() {
        c1.close()
        c2.close()
    })
    let signer = new_sync_signer(test_signers["ecdsa"])
    let server_conf = &ServerConfig { no_client_auth: true }
    server_conf.add_host_key(signer)
    let mutable server_err = Channel<Error>::new(1)
    concurrently { function() {
        let mutable reqs: Channel<&Request> = nil
        let mutable err_1: Error = nil
        (server, _, reqs, err_1) = new_server_conn(c1, server_conf)
        if err_1 == nil {
            concurrently { discard_requests(reqs) }
        }
        server_err.send(err_1)
    }() }
    client_conf.user = "test"
    client_conf.host_key_callback = insecure_ignore_host_key()
    let (conn, chans, mutable reqs_1, _tmp) = new_client_conn(c2, "", client_conf)
    err = _tmp
    if err != nil {
        t.fatalf("NewClientConn: %v", err)
    }
    {
        let mutable err_2 = server_err.receive()
        if err_2 != nil {
            t.fatalf("NewServerConn: %v", err_2)
        }
    }
    signer.called.receive()
    client = new_client(conn, chans, reqs_1)
    t.cleanup(function() {
        client.close()
    })
    rekey_1 = function() {
        t.helper()
        assert_as<&HandshakeTransport>(assert_as<&Connection>(conn).transport).request_key_exchange()
        signer.called.receive()
        {
            let (_, _, err_3) = client.send_request("test@golang.org", true, nil)
            if err_3 != nil {
                t.fatalf("SendRequest: %v", err_3)
            }
        }
    }
    return (client, server, rekey_1)
}

export function test_negotiated_algorithms_rekey(t: &testing::T) {
    let (client, server, rekey_1) = rekey_pair(t, &ClientConfig { Config: Config { ciphers: ([string]) { CIPHER_AES128_GCM, CIPHER_AES256_GCM } } })
    let check_cipher = function(want: string) {
        t.helper()
        let client_algs = assert_as<AlgorithmsConnMetadata>(client.Conn).algorithms()
        let server_algs = assert_as<AlgorithmsConnMetadata>(server.Conn).algorithms()
        if (client_algs.read.cipher != want) or (client_algs.write.cipher != want) {
            t.errorf("client ciphers: got read %q, write %q, want %q", client_algs.read.cipher, client_algs.write.cipher, want)
        }
        if not reflect::deep_equal(client_algs, server_algs) {
            t.errorf("client algorithms %+v differ from server algorithms %+v", client_algs, server_algs)
        }
    }
    check_cipher(CIPHER_AES128_GCM)
    let mutable tr = assert_as<&HandshakeTransport>(assert_as<&Connection>(client.Conn).transport)
    tr.mu.lock()
    tr.config.ciphers = ([string]) { CIPHER_AES256_GCM }
    tr.mu.unlock()
    rekey_1()
    check_cipher(CIPHER_AES256_GCM)
}

export function test_negotiated_algorithms_concurrent_rekey(t: &testing::T) {
    let (client, server, rekey_1) = rekey_pair(t, &ClientConfig {})
    let stop = Channel<struct {}>::new()
    let done = Channel<struct {}>::new()
    concurrently { function() {
        defer close(done)
        loop {
            wait race {
                stop.receive() => {
                    return
                }
                _ => {
                }
            }
            for conn in ([Conn]) { client.Conn, server.Conn } {
                {
                    let algs = assert_as<AlgorithmsConnMetadata>(conn).algorithms()
                    if algs.key_exchange == "" {
                        t.errorf("empty key exchange algorithm in %+v", algs)
                    }
                }
            }
        }
    }() }
    for _ in 0..<5 {
        rekey_1()
    }
    close(stop)
    done.receive()
}

export function test_algorithm_negotiation_error(t: &testing::T) {
    let (c1, c2, mutable err) = net_pipe()
    if err != nil {
        t.fatalf("netPipe: %v", err)
    }
    defer c1.close()
    defer c2.close()
    let server_conf = &ServerConfig { Config: Config { ciphers: ([string]) { CIPHER_AES128_CTR, CIPHER_AES256_CTR } }, password_callback: function(conn: ConnMetadata, password_1: [byte]) -> (&Permissions, Error) {
        return (&Permissions {}, nil)
    } }
    server_conf.add_host_key(test_signers["rsa"])
    let mutable srv_err_ch = Channel<Error>::new(1)
    concurrently { function() {
        let (_, _, _, err_1) = new_server_conn(c1, server_conf)
        srv_err_ch.send(err_1)
    }() }
    let client_conf = &ClientConfig { Config: Config { ciphers: ([string]) { CIPHER_AES128_GCM, CIPHER_AES256_GCM } }, user: "test", auth: ([AuthMethod]) { password("testpw") }, host_key_callback: fixed_host_key(test_signers["rsa"].public_key()) }
    (_, _, _, err) = new_client_conn(c2, "", client_conf)
    if err == nil {
        t.fatal("client connection succeeded expected algorithm negotiation error")
    }
    let mutable negotiation_error: &AlgorithmNegotiationError = nil
    if not errors::as(err, &negotiation_error) {
        t.fatalf("expected algorithm negotiation error, got %v", err)
    }
    let mutable expected_error_string = fmt::sprintf("ssh: handshake failed: ssh: no common algorithm for client to server cipher; we offered: %q, peer offered: %q", client_conf.ciphers, server_conf.ciphers)
    if err.error() != expected_error_string {
        t.fatalf("expected error string %q, got %q", expected_error_string, err.error())
    }
    if not reflect::deep_equal(negotiation_error.requested_algorithms, server_conf.ciphers) {
        t.fatalf("expected requested algorithms %v, got %v", server_conf.ciphers, negotiation_error.requested_algorithms)
    }
    if not reflect::deep_equal(negotiation_error.supported_algorithms, client_conf.ciphers) {
        t.fatalf("expected supported algorithms %v, got %v", client_conf.ciphers, negotiation_error.supported_algorithms)
    }
    err = srv_err_ch.receive()
    negotiation_error = nil
    if not errors::as(err, &negotiation_error) {
        t.fatalf("expected algorithm negotiation error, got %v", err)
    }
    expected_error_string = fmt::sprintf("ssh: no common algorithm for client to server cipher; we offered: %q, peer offered: %q", server_conf.ciphers, client_conf.ciphers)
    if err.error() != expected_error_string {
        t.fatalf("expected error string %q, got %q", expected_error_string, err.error())
    }
    if not reflect::deep_equal(negotiation_error.requested_algorithms, client_conf.ciphers) {
        t.fatalf("expected requested algorithms %v, got %v", client_conf.ciphers, negotiation_error.requested_algorithms)
    }
    if not reflect::deep_equal(negotiation_error.supported_algorithms, server_conf.ciphers) {
        t.fatalf("expected supported algorithms %v, got %v", server_conf.ciphers, negotiation_error.supported_algorithms)
    }
}
