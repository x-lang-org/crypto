// Copyright 2013 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import crypto.sha256
import errors
import fmt
import io
import log
import net
import slices
import strings
import sync
import sync.atomic

// debugHandshake, if set, prints messages sent and received.  Key
// exchange messages are printed as if DH were used, so the debug
// messages are wrong when using ECDH.
const DEBUG_HANDSHAKE = false

// chanSize sets the amount of buffering SSH connections. This is
// primarily for testing: setting chanSize=0 uncovers deadlocks more
// quickly.
const CHAN_SIZE = 16

// maxPendingPackets sets the maximum number of packets to queue while waiting
// for KEX to complete. This limits the total pending data to maxPendingPackets
// * maxPacket bytes, which is ~16.8MB.
const MAX_PENDING_PACKETS = 64

// keyingTransport is a packet based transport that supports key
// changes. It need not be thread-safe. It should pass through
// msgNewKeys in both directions.
interface KeyingTransport extends PacketConn {
    private function prepare_key_change(&NegotiatedAlgorithms, &KexResult) -> Error
    private function set_strict_mode() -> Error
    private function set_initial_kex_done()
}

// handshakeTransport implements rekeying on top of a keyingTransport
// and offers a thread-safe writePacket() interface.
struct HandshakeTransport {
    conn: KeyingTransport,
    config: &Config,
    server_version: [byte],
    client_version: [byte],
    host_keys: [Signer],
    public_key_auth_algorithms: [string],
    host_key_algorithms: [string],
    incoming: Channel<[byte]>,
    read_error: Error,
    mu: sync::Mutex,
    write_cond: &sync::Cond,
    write_error: Error,
    sent_init_packet: [byte],
    sent_init_msg: &KexInitMsg,
    pending_packets: [[byte]],
    write_packets_left: uint32,
    write_bytes_left: int64,
    user_auth_complete: boolean,
    request_kex: Channel<struct {}>,
    start_kex: Channel<&PendingKex>,
    kex_loop_done: Channel<struct {}>,
    host_key_callback: HostKeyCallback,
    dial_address: string,
    remote_addr: net::Addr,
    accepted_host_key: [byte; sha256::SIZE],
    banner_callback: BannerCallback,
    algorithms: atomic::Pointer<NegotiatedAlgorithms>,
    read_packets_left: uint32,
    read_bytes_left: int64,
    session_id: [byte],
    strict_mode: boolean,
}

struct PendingKex {
    other_init: [byte],
    done: Channel<Error>,
}

function new_handshake_transport(conn: KeyingTransport, config: &Config, client_version: [byte], server_version: [byte]) -> &HandshakeTransport {
    let mutable t = &HandshakeTransport { conn: conn, server_version: server_version, client_version: client_version, incoming: Channel<[byte]>::new(CHAN_SIZE), request_kex: Channel<struct {}>::new(1), start_kex: Channel<&PendingKex>::new(), kex_loop_done: Channel<struct {}>::new(), config: config }
    t.write_cond = sync::new_cond(&t.mu)
    t.reset_read_thresholds()
    t.reset_write_thresholds()
    t.request_kex.send(struct {} {})
    return t
}

function new_client_transport(conn: KeyingTransport, client_version: [byte], server_version: [byte], config: &ClientConfig, dial_addr: string, addr: net::Addr) -> &HandshakeTransport {
    let mutable t = new_handshake_transport(conn, &config.Config, client_version, server_version)
    t.dial_address = dial_addr
    t.remote_addr = addr
    t.host_key_callback = config.host_key_callback
    t.banner_callback = config.banner_callback
    if config.host_key_algorithms.length() > 0 {
        t.host_key_algorithms = config.host_key_algorithms
    } else {
        t.host_key_algorithms = default_host_key_algos
    }
    concurrently { t.read_loop() }
    concurrently { t.kex_loop() }
    return t
}

function new_server_transport(conn: KeyingTransport, client_version: [byte], server_version: [byte], config: &ServerConfig) -> &HandshakeTransport {
    let mutable t = new_handshake_transport(conn, &config.Config, client_version, server_version)
    t.host_keys = config.host_keys
    t.public_key_auth_algorithms = config.public_key_auth_algorithms
    concurrently { t.read_loop() }
    concurrently { t.kex_loop() }
    return t
}

function (t: &HandshakeTransport).get_session_id() -> [byte] {
    return t.session_id
}

function (t: &HandshakeTransport).get_algorithms() -> NegotiatedAlgorithms {
    return *t.algorithms.load()
}

// waitSession waits for the session to be established. This should be
// the first thing to call after instantiating handshakeTransport.
function (t: &HandshakeTransport).wait_session() -> Error {
    let (p, err) = t.read_packet()
    if err != nil {
        return err
    }
    if p[0] != MSG_NEW_KEYS {
        return fmt::errorf("ssh: first packet should be msgNewKeys")
    }
    return nil
}

function (t: &HandshakeTransport).id() -> string {
    if t.host_keys.length() > 0 {
        return "server"
    }
    return "client"
}

function (t: &HandshakeTransport).print_packet(p: [byte], write: boolean) {
    let mutable action = "got"
    if write {
        action = "sent"
    }
    if (p[0] == MSG_CHANNEL_DATA) or (p[0] == MSG_CHANNEL_EXTENDED_DATA) {
        log::printf("%s %s data (packet %d bytes)", t.id(), action, p.length())
    } else {
        let (msg, err) = decode(p)
        log::printf("%s %s %T %v (%v)", t.id(), action, msg, msg, err)
    }
}

function (t: &HandshakeTransport).read_packet() -> ([byte], Error) {
    let (p, ok) = t.incoming.receive()
    if not ok {
        return (nil, t.read_error)
    }
    return (p, nil)
}

function (mutable t: &HandshakeTransport).read_loop() {
    let mutable first = true
    loop {
        let (p, err) = t.read_one_packet(first)
        first = false
        if err != nil {
            t.read_error = err
            close(t.incoming)
            break
        }
        if not ((t.session_id == nil) and t.strict_mode) and ((p[0] == MSG_IGNORE) or (p[0] == MSG_DEBUG)) {
            continue
        }
        t.incoming.send(p)
    }
    t.record_write_error(t.read_error)
    close(t.start_kex)
}

function (t: &HandshakeTransport).push_packet(p: [byte]) -> Error {
    if DEBUG_HANDSHAKE {
        t.print_packet(p, true)
    }
    return t.conn.write_packet(p)
}

function (t: &HandshakeTransport).get_write_error() -> Error {
    t.mu.lock()
    defer t.mu.unlock()
    return t.write_error
}

function (mutable t: &HandshakeTransport).record_write_error(err: Error) {
    t.mu.lock()
    defer t.mu.unlock()
    if (t.write_error == nil) and (err != nil) {
        t.write_error = err
        t.write_cond.broadcast()
    }
}

function (mutable t: &HandshakeTransport).request_key_exchange() {
    wait race {
        t.request_kex.send(struct {} {}) => {
        }
        _ => {
        }
    }
}

function (mutable t: &HandshakeTransport).reset_write_thresholds() {
    t.write_packets_left = PACKET_REKEY_THRESHOLD
    if t.config.rekey_threshold > 0 {
        t.write_bytes_left = (t.config.rekey_threshold as int64)
    } else {
        {
            let algs = t.algorithms.load()
            if algs != nil {
                t.write_bytes_left = algs.write.rekey_bytes()
            } else {
                t.write_bytes_left = 1 << 30
            }
        }
    }
}

function (mutable t: &HandshakeTransport).kex_loop() {
    label 'write:
    while t.get_write_error() == nil {
        let mutable request: &PendingKex = nil
        let mutable sent: boolean = false
        while (request == nil) or not sent {
            let mutable ok: boolean = false
            wait race {
                (request, ok) = t.start_kex.receive() => {
                    if not ok {
                        break 'write
                    }
                }
                t.request_kex.receive() => {
                    break
                }
            }
            if not sent {
                {
                    let err = t.send_kex_init()
                    if err != nil {
                        t.record_write_error(err)
                        break
                    }
                }
                sent = true
            }
        }
        {
            let err_1 = t.get_write_error()
            if err_1 != nil {
                if request != nil {
                    request.done.send(err_1)
                }
                break
            }
        }
        let err_2 = t.enter_key_exchange(request.other_init)
        t.mu.lock()
        t.write_error = err_2
        t.sent_init_packet = nil
        t.sent_init_msg = nil
        t.reset_write_thresholds()
        label 'clear:
        loop {
            wait race {
                t.request_kex.receive() => {
                }
                _ => {
                    break 'clear
                }
            }
        }
        request.done.send(t.write_error)
        for p in t.pending_packets {
            t.write_error = t.push_packet(p)
            if t.write_error != nil {
                break
            }
        }
        t.pending_packets = t.pending_packets[..<0]
        t.write_cond.broadcast()
        t.mu.unlock()
    }
    t.conn.close()
    for request_1 in t.start_kex {
        request_1.done.send(t.get_write_error())
    }
    close(t.kex_loop_done)
}

// The protocol uses uint32 for packet counters, so we can't let them
// reach 1<<32.  We will actually read and write more packets than
// this, though: the other side may send more packets, and after we
// hit this limit on writing we will send a few more packets for the
// key exchange itself.
const PACKET_REKEY_THRESHOLD = (1 << 31)

function (mutable t: &HandshakeTransport).reset_read_thresholds() {
    t.read_packets_left = PACKET_REKEY_THRESHOLD
    if t.config.rekey_threshold > 0 {
        t.read_bytes_left = (t.config.rekey_threshold as int64)
    } else {
        {
            let algs = t.algorithms.load()
            if algs != nil {
                t.read_bytes_left = algs.read.rekey_bytes()
            } else {
                t.read_bytes_left = 1 << 30
            }
        }
    }
}

function (mutable t: &HandshakeTransport).read_one_packet(first: boolean) -> ([byte], Error) {
    let (p, mutable err) = t.conn.read_packet()
    if err != nil {
        return (nil, err)
    }
    if t.read_packets_left > 0 {
        t.read_packets_left -= 1
    } else {
        t.request_key_exchange()
    }
    if t.read_bytes_left > 0 {
        t.read_bytes_left -= (p.length() as int64)
    } else {
        t.request_key_exchange()
    }
    if DEBUG_HANDSHAKE {
        t.print_packet(p, false)
    }
    if first and (p[0] != MSG_KEX_INIT) {
        return (nil, fmt::errorf("ssh: first packet should be msgKexInit"))
    }
    if p[0] != MSG_KEX_INIT {
        return (p, nil)
    }
    let first_kex = t.session_id == nil
    let kex = PendingKex { done: Channel<Error>::new(1), other_init: p }
    t.start_kex.send(&kex)
    err = kex.done.receive()
    if DEBUG_HANDSHAKE {
        log::printf("%s exited key exchange (first %v), err %v", t.id(), first_kex, err)
    }
    if err != nil {
        return (nil, err)
    }
    t.reset_read_thresholds()
    let mutable success_packet = ([byte]) { MSG_IGNORE }
    if first_kex {
        success_packet = ([byte]) { MSG_NEW_KEYS }
    }
    return (success_packet, nil)
}

const KEX_STRICT_CLIENT = "kex-strict-c-v00@openssh.com"
const KEX_STRICT_SERVER = "kex-strict-s-v00@openssh.com"

// sendKexInit sends a key change message.
function (mutable t: &HandshakeTransport).send_kex_init() -> Error {
    t.mu.lock()
    defer t.mu.unlock()
    if t.sent_init_msg != nil {
        return nil
    }
    let mutable msg = &KexInitMsg { ciphers_client_server: t.config.ciphers, ciphers_server_client: t.config.ciphers, ma_cs_client_server: t.config.ma_cs, ma_cs_server_client: t.config.ma_cs, compression_client_server: supported_compressions, compression_server_client: supported_compressions }
    io::read_full(t.config.rand, msg.cookie[..])
    msg.kex_algos = ([string])::with_capacity(t.config.key_exchanges.length() + 2)
    msg.kex_algos = msg.kex_algos.extend(t.config.key_exchanges)
    let is_server = t.host_keys.length() > 0
    if is_server {
        for k in t.host_keys {
            let key_format = k.public_key().type()
            when k is {
                MultiAlgorithmSigner as s => {
                    for algo in algorithms_for_key_format(key_format) {
                        if slices::contains(s.algorithms(), underlying_algo(algo)) {
                            msg.server_host_key_algos = msg.server_host_key_algos.appending(algo)
                        }
                    }
                }
                AlgorithmSigner => {
                    msg.server_host_key_algos = msg.server_host_key_algos.extend(algorithms_for_key_format(key_format))
                }
                _ => {
                    msg.server_host_key_algos = msg.server_host_key_algos.appending(key_format)
                }
            }
        }
        if t.session_id == nil {
            msg.kex_algos = msg.kex_algos.appending(KEX_STRICT_SERVER)
        }
    } else {
        msg.server_host_key_algos = t.host_key_algorithms
        {
            let first_key_exchange = t.session_id == nil
            if first_key_exchange {
                msg.kex_algos = msg.kex_algos.appending("ext-info-c")
                msg.kex_algos = msg.kex_algos.appending(KEX_STRICT_CLIENT)
            }
        }
    }
    let packet = marshal(msg)
    let packet_copy = ([byte])::with_length(packet.length())
    packet_copy.copy_from(packet)
    {
        let err = t.push_packet(packet_copy)
        if err != nil {
            return err
        }
    }
    t.sent_init_msg = msg
    t.sent_init_packet = packet
    return nil
}

let err_send_banner_phase = errors::new("ssh: SendAuthBanner outside of authentication phase")

function (mutable t: &HandshakeTransport).write_packet(p: [byte]) -> Error {
    t.mu.lock()
    defer t.mu.unlock()
    when p[0] is {
        MSG_KEX_INIT => {
            return errors::new("ssh: only handshakeTransport can send kexInit")
        }
        MSG_NEW_KEYS => {
            return errors::new("ssh: only handshakeTransport can send newKeys")
        }
        MSG_USER_AUTH_BANNER => {
            if t.user_auth_complete {
                return err_send_banner_phase
            }
        }
        MSG_USER_AUTH_SUCCESS => {
            t.user_auth_complete = true
        }
    }
    if t.write_error != nil {
        return t.write_error
    }
    if t.sent_init_msg != nil {
        if t.pending_packets.length() < MAX_PENDING_PACKETS {
            let cp = ([byte])::with_length(p.length())
            cp.copy_from(p)
            t.pending_packets = t.pending_packets.appending(cp)
            return nil
        }
        while t.sent_init_msg != nil {
            t.write_cond.wait()
            if t.write_error != nil {
                return t.write_error
            }
        }
    }
    if t.write_bytes_left > 0 {
        t.write_bytes_left -= (p.length() as int64)
    } else {
        t.request_key_exchange()
    }
    if t.write_packets_left > 0 {
        t.write_packets_left -= 1
    } else {
        t.request_key_exchange()
    }
    {
        let err = t.push_packet(p)
        if err != nil {
            t.write_error = err
            t.write_cond.broadcast()
            return err
        }
    }
    return nil
}

export function (t: &HandshakeTransport).close() -> Error {
    let err = t.conn.close()
    t.kex_loop_done.receive()
    return err
}

function (mutable t: &HandshakeTransport).enter_key_exchange(other_init_packet: [byte]) -> Error {
    if DEBUG_HANDSHAKE {
        log::printf("%s entered key exchange", t.id())
    }
    let other_init = &KexInitMsg {}
    {
        let mutable err = unmarshal(other_init_packet, other_init)
        if err != nil {
            return err
        }
    }
    let mutable magics = HandshakeMagics { client_version: t.client_version, server_version: t.server_version, client_kex_init: other_init_packet, server_kex_init: t.sent_init_packet }
    let mutable client_init = other_init
    let mutable server_init = t.sent_init_msg
    let is_client = t.host_keys.length() == 0
    if is_client {
        (client_init, server_init) = (server_init, client_init)
        magics.client_kex_init = t.sent_init_packet
        magics.server_kex_init = other_init_packet
    }
    let (algs, mutable err_1) = find_agreed_algorithms(is_client, client_init, server_init)
    if err_1 != nil {
        return err_1
    }
    if (t.session_id == nil) and ((is_client and slices::contains(server_init.kex_algos, KEX_STRICT_SERVER)) or (not is_client and slices::contains(client_init.kex_algos, KEX_STRICT_CLIENT))) {
        t.strict_mode = true
        {
            let mutable err_2 = t.conn.set_strict_mode()
            if err_2 != nil {
                return err_2
            }
        }
    }
    if other_init.first_kex_follows and ((client_init.kex_algos[0] != server_init.kex_algos[0]) or (client_init.server_host_key_algos[0] != server_init.server_host_key_algos[0])) {
        {
            let (_, mutable err_3) = t.conn.read_packet()
            if err_3 != nil {
                return err_3
            }
        }
    }
    let (kex, ok) = kex_algo_map[algs.key_exchange]
    if not ok {
        return fmt::errorf("ssh: unexpected key exchange algorithm %v", algs.key_exchange)
    }
    let mutable result: &KexResult = nil
    if t.host_keys.length() > 0 {
        (result, err_1) = t.server_1(kex, algs.host_key, &magics)
    } else {
        (result, err_1) = t.client_1(kex, algs.host_key, &magics)
    }
    if err_1 != nil {
        return err_1
    }
    let first_key_exchange = t.session_id == nil
    if first_key_exchange {
        t.session_id = result.h
    }
    result.session_id = t.session_id
    {
        let mutable err_4 = t.conn.prepare_key_change(algs, result)
        if err_4 != nil {
            return err_4
        }
    }
    {
        err_1 = t.conn.write_packet(([byte]) { MSG_NEW_KEYS })
        if err_1 != nil {
            return err_1
        }
    }
    if not is_client and first_key_exchange and slices::contains(client_init.kex_algos, "ext-info-c") {
        let supported_pub_key_auth_algos_list = strings::join(t.public_key_auth_algorithms, ",")
        let mutable ext_info = &ExtInfoMsg { num_extensions: 2, payload: ([byte])::with_capacity(4 + 15 + 4 + supported_pub_key_auth_algos_list.length() + 4 + 16 + 4 + 1) }
        ext_info.payload = append_int(ext_info.payload, "server-sig-algs".length())
        ext_info.payload = ext_info.payload.extend("server-sig-algs")
        ext_info.payload = append_int(ext_info.payload, supported_pub_key_auth_algos_list.length())
        ext_info.payload = ext_info.payload.extend(supported_pub_key_auth_algos_list)
        ext_info.payload = append_int(ext_info.payload, "ping@openssh.com".length())
        ext_info.payload = ext_info.payload.extend("ping@openssh.com")
        ext_info.payload = append_int(ext_info.payload, 1)
        ext_info.payload = ext_info.payload.extend("0")
        {
            let mutable err_5 = t.conn.write_packet(marshal(ext_info))
            if err_5 != nil {
                return err_5
            }
        }
    }
    {
        let (packet, mutable err_6) = t.conn.read_packet()
        if err_6 != nil {
            return err_6
        } else if packet[0] != MSG_NEW_KEYS {
            return unexpected_message_error(MSG_NEW_KEYS, packet[0])
        }
    }
    if first_key_exchange {
        t.conn.set_initial_kex_done()
    }
    t.algorithms.store(algs)
    return nil
}

// algorithmSignerWrapper is an AlgorithmSigner that only supports the default
// key format algorithm.
//
// This is technically a violation of the AlgorithmSigner interface, but it
// should be unreachable given where we use this. Anyway, at least it returns an
// error instead of panicing or producing an incorrect signature.
struct AlgorithmSignerWrapper {
    export Signer,
}

export function (a: AlgorithmSignerWrapper).sign_with_algorithm(rand: io::Reader, data: [byte], algorithm: string) -> (&Signature, Error) {
    if algorithm != underlying_algo(a.public_key().type()) {
        return (nil, errors::new("ssh: internal error: algorithmSignerWrapper invoked with non-default algorithm"))
    }
    return a.sign(rand, data)
}

function pick_host_key(host_keys: [Signer], algo: string) -> AlgorithmSigner {
    for k in host_keys {
        {
            let (s, ok) = try_as<MultiAlgorithmSigner>(k)
            if ok {
                if not slices::contains(s.algorithms(), underlying_algo(algo)) {
                    continue
                }
            }
        }
        if algo == k.public_key().type() {
            return AlgorithmSignerWrapper { Signer: k }
        }
        let (k_1, ok_1) = try_as<AlgorithmSigner>(k)
        if not ok_1 {
            continue
        }
        for a in algorithms_for_key_format(k_1.public_key().type()) {
            if algo == a {
                return k_1
            }
        }
    }
    return nil
}

function (t: &HandshakeTransport).server_1(kex: KexAlgorithm, host_key_algo: string, magics: &HandshakeMagics) -> (&KexResult, Error) {
    let host_key = pick_host_key(t.host_keys, host_key_algo)
    if host_key == nil {
        return (nil, errors::new("ssh: internal error: negotiated unsupported signature type"))
    }
    let (r, err) = kex.server(t.conn, t.config.rand, magics, host_key, host_key_algo)
    return (r, err)
}

function (mutable t: &HandshakeTransport).client_1(kex: KexAlgorithm, host_key_algo: string, magics: &HandshakeMagics) -> (&KexResult, Error) {
    let (result, mutable err) = kex.client(t.conn, t.config.rand, magics)
    if err != nil {
        return (nil, err)
    }
    let (host_key, _tmp) = parse_public_key(result.host_key)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    {
        let mutable err_1 = verify_host_key_signature(host_key, host_key_algo, result)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    {
        let h = sha256::sum256(result.host_key)
        if h != t.accepted_host_key {
            {
                let mutable err_2 = t.host_key_callback(t.dial_address, t.remote_addr, host_key)
                if err_2 != nil {
                    return (nil, err_2)
                }
            }
            t.accepted_host_key = h
        }
    }
    return (result, nil)
}
