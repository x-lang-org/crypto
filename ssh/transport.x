// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import bufio
import bytes
import errors
import fmt
import io
import log

// debugTransport if set, will print packet types as they go over the
// wire. No message decoding is done, to minimize the impact on timing.
const DEBUG_TRANSPORT = false

// packetConn represents a transport that implements packet based
// operations.
interface PacketConn {
    private function write_packet(packet: [byte]) -> Error
    private function read_packet() -> ([byte], Error)
    function close() -> Error
}

// transport is the keyingTransport that implements the SSH packet
// protocol.
struct Transport {
    reader: ConnectionState,
    writer: ConnectionState,
    buf_reader: &bufio::Reader,
    buf_writer: &bufio::Writer,
    rand: io::Reader,
    is_client: boolean,
    export io::Closer,
    strict_mode: boolean,
    initial_kex_done: boolean,
}

// packetCipher represents a combination of SSH encryption/MAC
// protocol.  A single instance should be used for one direction only.
interface PacketCipher {
    private function write_cipher_packet(seqnum: uint32, w: io::Writer, rand: io::Reader, packet: [byte]) -> Error
    private function read_cipher_packet(seqnum: uint32, r: io::Reader) -> ([byte], Error)
}

// connectionState represents one side (read or write) of the
// connection. This is necessary because each direction has its own
// keys, and can even have its own algorithms
struct ConnectionState {
    private PacketCipher,
    seq_num: uint32,
    dir: Direction,
    pending_key_change: Channel<PacketCipher>,
}

function (mutable t: &Transport).set_strict_mode() -> Error {
    if t.reader.seq_num != 1 {
        return errors::new("ssh: sequence number != 1 when strict KEX mode requested")
    }
    t.strict_mode = true
    return nil
}

function (mutable t: &Transport).set_initial_kex_done() {
    t.initial_kex_done = true
}

// prepareKeyChange sets up key material for a keychange. The key changes in
// both directions are triggered by reading and writing a msgNewKey packet
// respectively.
function (mutable t: &Transport).prepare_key_change(algs: &NegotiatedAlgorithms, kex_result: &KexResult) -> Error {
    let (mutable ciph, mutable err) = new_packet_cipher(t.reader.dir, algs.read, kex_result)
    if err != nil {
        return err
    }
    t.reader.pending_key_change.send(ciph)
    (ciph, err) = new_packet_cipher(t.writer.dir, algs.write, kex_result)
    if err != nil {
        return err
    }
    t.writer.pending_key_change.send(ciph)
    return nil
}

function (t: &Transport).print_packet(p: [byte], write: boolean) {
    if p.length() == 0 {
        return
    }
    let mutable who = "server"
    if t.is_client {
        who = "client"
    }
    let mutable what = "read"
    if write {
        what = "write"
    }
    log::println(what, who, p[0])
}

// Read and decrypt next packet.
function (t: &Transport).read_packet() -> ([byte], Error) {
    let mutable p: [byte] = nil
    _ = p
    let mutable err: Error = nil
    _ = err
    loop {
        (p, err) = t.reader.read_packet(t.buf_reader, t.strict_mode)
        if err != nil {
            break
        }
        if (p.length() == 0) or (t.strict_mode and not t.initial_kex_done) or ((p[0] != MSG_IGNORE) and (p[0] != MSG_DEBUG)) {
            break
        }
    }
    if DEBUG_TRANSPORT {
        t.print_packet(p, false)
    }
    return (p, err)
}

function (mutable s: &ConnectionState).read_packet(r: &bufio::Reader, strict_mode: boolean) -> ([byte], Error) {
    let (packet, mutable err) = s.PacketCipher.read_cipher_packet(s.seq_num, r)
    s.seq_num += 1
    if (err == nil) and (packet.length() == 0) {
        err = errors::new("ssh: zero length packet")
    }
    if packet.length() > 0 {
        when packet[0] is {
            MSG_NEW_KEYS => {
                wait race {
                    let cipher = s.pending_key_change.receive() => {
                        s.PacketCipher = cipher
                        if strict_mode {
                            s.seq_num = 0
                        }
                    }
                    _ => {
                        return (nil, errors::new("ssh: got bogus newkeys message"))
                    }
                }
            }
            MSG_DISCONNECT => {
                let msg: DisconnectMsg = DisconnectMsg {}
                {
                    let mutable err_1 = unmarshal(packet, &msg)
                    if err_1 != nil {
                        return (nil, err_1)
                    }
                }
                return (nil, &msg)
            }
        }
    }
    let fresh = ([byte])::with_length(packet.length())
    fresh.copy_from(packet)
    return (fresh, err)
}

function (t: &Transport).write_packet(packet: [byte]) -> Error {
    if DEBUG_TRANSPORT {
        t.print_packet(packet, true)
    }
    return t.writer.write_packet(t.buf_writer, t.rand, packet, t.strict_mode)
}

function (mutable s: &ConnectionState).write_packet(w: &bufio::Writer, rand: io::Reader, packet: [byte], strict_mode: boolean) -> Error {
    let change_keys = (packet.length() > 0) and (packet[0] == MSG_NEW_KEYS)
    let mutable err = s.PacketCipher.write_cipher_packet(s.seq_num, w, rand, packet)
    if err != nil {
        return err
    }
    {
        err = w.flush()
        if err != nil {
            return err
        }
    }
    s.seq_num += 1
    if change_keys {
        wait race {
            let cipher = s.pending_key_change.receive() => {
                s.PacketCipher = cipher
                if strict_mode {
                    s.seq_num = 0
                }
            }
            _ => {
                panic("ssh: no key material for msgNewKeys")
            }
        }
    }
    return err
}

function new_transport(rwc: io::ReadWriteCloser, rand: io::Reader, is_client: boolean) -> &Transport {
    let mutable t = &Transport { buf_reader: bufio::new_reader(rwc), buf_writer: bufio::new_writer(rwc), rand: rand, reader: ConnectionState { PacketCipher: &StreamPacketCipher { cipher: NoneCipher {} }, pending_key_change: Channel<PacketCipher>::new(1) }, writer: ConnectionState { PacketCipher: &StreamPacketCipher { cipher: NoneCipher {} }, pending_key_change: Channel<PacketCipher>::new(1) }, Closer: rwc }
    t.is_client = is_client
    if is_client {
        t.reader.dir = server_keys
        t.writer.dir = client_keys
    } else {
        t.reader.dir = client_keys
        t.writer.dir = server_keys
    }
    return t
}

struct Direction {
    iv_tag: [byte],
    key_tag: [byte],
    mac_key_tag: [byte],
}

let server_keys = Direction { iv_tag: ([byte]) { 'B' }, key_tag: ([byte]) { 'D' }, mac_key_tag: ([byte]) { 'F' } }
let client_keys = Direction { iv_tag: ([byte]) { 'A' }, key_tag: ([byte]) { 'C' }, mac_key_tag: ([byte]) { 'E' } }

// setupKeys sets the cipher and MAC keys from kex.K, kex.H and sessionId, as
// described in RFC 4253, section 6.4. direction should either be serverKeys
// (to setup server->client keys) or clientKeys (for client->server keys).
function new_packet_cipher(d: Direction, algs: DirectionAlgorithms, kex: &KexResult) -> (PacketCipher, Error) {
    let cipher_mode = cipher_modes[algs.cipher]
    if cipher_mode == nil {
        return (nil, fmt::errorf("ssh: unsupported cipher %v", algs.cipher))
    }
    let iv = ([byte])::with_length(cipher_mode.iv_size)
    let key = ([byte])::with_length(cipher_mode.key_size)
    generate_key_material(iv, d.iv_tag, kex)
    generate_key_material(key, d.key_tag, kex)
    let mutable mac_key: [byte] = nil
    if not aead_ciphers[algs.cipher] {
        let mac_mode = mac_modes[algs.mac]
        mac_key = ([byte])::with_length(mac_mode.key_size)
        generate_key_material(mac_key, d.mac_key_tag, kex)
    }
    return cipher_modes[algs.cipher].create(key, iv, mac_key, algs)
}

// generateKeyMaterial fills out with key material generated from tag, K, H
// and sessionId, as specified in RFC 4253, section 7.2.
function generate_key_material(mutable out: [byte], tag: [byte], r: &KexResult) {
    let mutable digests_so_far: [byte] = nil
    let h = r.hash.new()
    while out.length() > 0 {
        h.reset()
        h.write(r.k)
        h.write(r.h)
        if digests_so_far.length() == 0 {
            h.write(tag)
            h.write(r.session_id)
        } else {
            h.write(digests_so_far)
        }
        let digest = h.sum(nil)
        let n = out.copy_from(digest)
        out = out[n..]
        if out.length() > 0 {
            digests_so_far = digests_so_far.extend(digest)
        }
    }
}

const PACKAGE_VERSION = "SSH-2.0-Go"

// Sends and receives a version line.  The versionLine string should
// be US ASCII, start with "SSH-2.0-", and should not include a
// newline. exchangeVersions returns the other side's version line.
function exchange_versions(rw: io::ReadWriter, version_line: [byte]) -> ([byte], Error) {
    let mutable them: [byte] = nil
    _ = them
    let mutable err: Error = nil
    _ = err
    for c in version_line {
        if c < 32 {
            return (nil, errors::new("ssh: junk character in version line"))
        }
    }
    {
        (_, err) = rw.write(version_line.appending_all(['\r', '\n']))
        if err != nil {
            return (them, err)
        }
    }
    (them, err) = read_version(rw)
    return (them, err)
}

// maxVersionStringBytes is the maximum number of bytes that we'll
// accept as a version string. RFC 4253 section 4.2 limits this at 255
// chars
const MAX_VERSION_STRING_BYTES = 255

// maxPreVersionLines is the maximum number of lines sent by the peer
// before the version string. Each of these lines is limited to a maximum
// of maxVersionStringBytes chars. Lines sent before the version string
// are silently ignored.
const MAX_PRE_VERSION_LINES = 1024

// Read version string as specified by RFC 4253, section 4.2.
function read_version(r: io::Reader) -> ([byte], Error) {
    let mutable version_string = ([byte])::with_capacity(64)
    let mutable ok: boolean = false
    let buf: [byte; 1] = ([byte; 1])::zero()
    {
        let mutable lines = 0
        while (version_string.length() < MAX_VERSION_STRING_BYTES) and (lines < MAX_PRE_VERSION_LINES) {
            let (_, err) = io::read_full(r, buf[..])
            if err != nil {
                return (nil, err)
            }
            if buf[0] == '\n' {
                if not bytes::has_prefix(version_string, ("SSH-" as [byte])) {
                    version_string = version_string[..<0]
                    lines += 1
                    continue
                }
                ok = true
                break
            }
            version_string = version_string.appending(buf[0])
        }
    }
    if not ok {
        return (nil, errors::new("ssh: overflow reading version string"))
    }
    if (version_string.length() > 0) and (version_string[version_string.length() - 1] == '\r') {
        version_string = version_string[..<version_string.length() - 1]
    }
    return (version_string, nil)
}
