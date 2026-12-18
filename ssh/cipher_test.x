// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import bytes
import crypto
import crypto.des
import crypto.rand
import encoding.binary
import io
import testing
import "golang.org/x/crypto/chacha20"
import "golang.org/x/crypto/internal/poly1305"

export function test_default_ciphers_exist(t: &testing::T) {
    for cipher_algo in supported_ciphers {
        {
            let (_, ok) = cipher_modes[cipher_algo]
            if not ok {
                t.errorf("supported cipher %q is unknown", cipher_algo)
            }
        }
    }
    for cipher_algo_1 in default_ciphers {
        {
            let (_, ok_1) = cipher_modes[cipher_algo_1]
            if not ok_1 {
                t.errorf("preferred cipher %q is unknown", cipher_algo_1)
            }
        }
    }
}

export function test_packet_ciphers(t: &testing::T) {
    let default_mac = HMACSHA256
    let default_cipher = CIPHER_AES128_CTR
    for (cipher, _) in cipher_modes {
        t.run("cipher=" + cipher, function(t_1: &testing::T) {
            test_packet_cipher(t_1, cipher, default_mac)
        })
    }
    for (mac, _) in mac_modes {
        t.run("mac=" + mac, function(t_2: &testing::T) {
            test_packet_cipher(t_2, default_cipher, mac)
        })
    }
}

// TestCBCEtMMinimalPacket checks that a packet as small as the ones OpenSSH
// sends is accepted. OpenSSH computes the padding for EtM MACs so that the
// encrypted portion alone is block aligned, and does not enforce the 16 bytes
// minimum packet size, so with a 8 bytes block size a single byte payload is
// sent as a 12 bytes packet.
export function test_cbc_et_m_minimal_packet(t: &testing::T) {
    let kr = &KexResult { hash: crypto::SHA1 }
    let algs = DirectionAlgorithms { cipher: INSECURE_CIPHER_TRIPLE_DESCBC, mac: HMACSHA256_ETM, compression: COMPRESSION_NONE }
    let (writer, mutable err) = new_packet_cipher(client_keys, algs, kr)
    if err != nil {
        t.fatalf("newPacketCipher: %v", err)
    }
    let (reader, _tmp) = new_packet_cipher(client_keys, algs, kr)
    err = _tmp
    if err != nil {
        t.fatalf("newPacketCipher: %v", err)
    }
    let cbc = assert_as<&CbcCipher>(writer)
    let payload = ([byte]) { MSG_REQUEST_FAILURE }
    let padding_length = des::BLOCK_SIZE - ((1 + payload.length()) % des::BLOCK_SIZE)
    let length = 1 + payload.length() + padding_length
    let mutable packet = ([byte])::with_length(4 + length)
    binary::big_endian.put_uint32(packet, (length as uint32))
    packet[4] = (padding_length as byte)
    packet[5..].copy_from(payload)
    {
        let (_, mutable err_1) = io::read_full(rand::reader, packet[5 + payload.length()..])
        if err_1 != nil {
            t.fatalf("ReadFull: %v", err_1)
        }
    }
    cbc.encrypter.crypt_blocks(packet[4..], packet[4..])
    cbc.mac.reset()
    cbc.mac.write(([byte])::with_length(4))
    cbc.mac.write(packet)
    packet = cbc.mac.sum(packet)
    let (got, _tmp_1) = reader.read_cipher_packet(0, bytes::new_reader(packet))
    err = _tmp_1
    if err != nil {
        t.fatalf("readCipherPacket: %v", err)
    }
    if not bytes::equal(got, payload) {
        t.errorf("got payload %v, want %v", got, payload)
    }
}

function test_packet_cipher(t: &testing::T, cipher: string, mac: string) {
    let kr = &KexResult { hash: crypto::SHA1 }
    let algs = DirectionAlgorithms { cipher: cipher, mac: mac, compression: COMPRESSION_NONE }
    let (client, mutable err) = new_packet_cipher(client_keys, algs, kr)
    if err != nil {
        t.fatalf("newPacketCipher(client, %q, %q): %v", cipher, mac, err)
    }
    let (server, _tmp) = new_packet_cipher(client_keys, algs, kr)
    err = _tmp
    if err != nil {
        t.fatalf("newPacketCipher(client, %q, %q): %v", cipher, mac, err)
    }
    let want = "bla bla"
    let input = (want as [byte])
    let buf = &bytes::Buffer {}
    {
        let mutable err_1 = client.write_cipher_packet(0, buf, rand::reader, input)
        if err_1 != nil {
            t.fatalf("writeCipherPacket(%q, %q): %v", cipher, mac, err_1)
        }
    }
    let (packet, _tmp_1) = server.read_cipher_packet(0, buf)
    err = _tmp_1
    if err != nil {
        t.fatalf("readCipherPacket(%q, %q): %v", cipher, mac, err)
    }
    if (packet as string) != want {
        t.errorf("roundtrip(%q, %q): got %q, want %q", cipher, mac, packet, want)
    }
}

export function test_cbc_oracle_counter_measure(t: &testing::T) {
    let kr = &KexResult { hash: crypto::SHA1 }
    let algs = DirectionAlgorithms { cipher: INSECURE_CIPHER_AES128_CBC, mac: HMACSHA1, compression: COMPRESSION_NONE }
    let (client, mutable err) = new_packet_cipher(client_keys, algs, kr)
    if err != nil {
        t.fatalf("newPacketCipher(client): %v", err)
    }
    let want = "bla bla"
    let input = (want as [byte])
    let buf = &bytes::Buffer {}
    {
        let mutable err_1 = client.write_cipher_packet(0, buf, rand::reader, input)
        if err_1 != nil {
            t.errorf("writeCipherPacket: %v", err_1)
        }
    }
    let packet_size = buf.len()
    buf.write(([byte])::with_length(2 * MAX_PACKET))
    let mutable last_read = -1
    {
        let mutable i = 0
        while i < packet_size {
            let (server, mutable err_2) = new_packet_cipher(client_keys, algs, kr)
            if err_2 != nil {
                t.fatalf("newPacketCipher(client): %v", err_2)
            }
            let fresh = &bytes::Buffer {}
            fresh.write(buf.bytes())
            fresh.bytes()[i] ^= 0x01
            let before = fresh.len()
            (_, err_2) = server.read_cipher_packet(0, fresh)
            if err_2 == nil {
                t.errorf("corrupt byte %d: readCipherPacket succeeded ", i)
                i += 1
                continue
            }
            {
                let (_, ok) = try_as<CbcError>(err_2)
                if not ok {
                    t.errorf("corrupt byte %d: got %v (%T), want cbcError", i, err_2, err_2)
                    i += 1
                    continue
                }
            }
            let after = fresh.len()
            let bytes_read = before - after
            if bytes_read < MAX_PACKET {
                t.errorf("corrupt byte %d: read %d bytes, want more than %d", i, bytes_read, MAX_PACKET)
                i += 1
                continue
            }
            if (i > 0) and (bytes_read != last_read) {
                t.errorf("corrupt byte %d: read %d bytes, want %d bytes read", i, bytes_read, last_read)
            }
            last_read = bytes_read
            i += 1
        }
    }
}

export function test_cve202143565(t: &testing::T) {
    let tests = ([struct { cipher: string, construct_packet: (PacketCipher) -> io::Reader }]) { struct { cipher: string, construct_packet: (PacketCipher) -> io::Reader } { cipher: CIPHER_AES128_GCM, construct_packet: function(client: PacketCipher) -> io::Reader {
        let mutable internal_cipher = assert_as<&GcmCipher>(client)
        let b = &bytes::Buffer {}
        let prefix = ([byte; 4])::zero()
        {
            let (_, err) = b.write(prefix[..])
            if err != nil {
                t.fatal(err)
            }
        }
        internal_cipher.buf = internal_cipher.aead.seal(internal_cipher.buf[..<0], internal_cipher.iv, ([byte])::with_length(0), prefix[..])
        {
            let (_, err_1) = b.write(internal_cipher.buf)
            if err_1 != nil {
                t.fatal(err_1)
            }
        }
        internal_cipher.inc_iv()
        return b
    } }, struct { cipher: string, construct_packet: (PacketCipher) -> io::Reader } { cipher: CIPHER_CHA_CHA20_POLY1305, construct_packet: function(client_1: PacketCipher) -> io::Reader {
        let mutable internal_cipher_1 = assert_as<&Chacha20Poly1305Cipher>(client_1)
        let b_1 = &bytes::Buffer {}
        let nonce = ([byte])::with_length(12)
        let (s, mutable err_2) = chacha20::new_unauthenticated_cipher(internal_cipher_1.content_key[..], nonce)
        if err_2 != nil {
            t.fatal(err_2)
        }
        let poly_key: [byte; 32] = ([byte; 32])::zero()
        let discard_buf: [byte; 32] = ([byte; 32])::zero()
        s.xor_key_stream(poly_key[..], poly_key[..])
        s.xor_key_stream(discard_buf[..], discard_buf[..])
        internal_cipher_1.buf = ([byte])::with_length(4 + poly1305::TAG_SIZE)
        binary::big_endian.put_uint32(internal_cipher_1.buf, 0)
        let (ls, _tmp) = chacha20::new_unauthenticated_cipher(internal_cipher_1.length_key[..], nonce)
        err_2 = _tmp
        if err_2 != nil {
            t.fatal(err_2)
        }
        ls.xor_key_stream(internal_cipher_1.buf, internal_cipher_1.buf[..<4])
        {
            let (_, mutable err_3) = io::read_full(rand::reader, internal_cipher_1.buf[4..<4])
            if err_3 != nil {
                t.fatal(err_3)
            }
        }
        s.xor_key_stream(internal_cipher_1.buf[4..], internal_cipher_1.buf[4..<4])
        let tag: [byte; poly1305::TAG_SIZE] = ([byte; poly1305::TAG_SIZE])::zero()
        poly1305::sum(&tag, internal_cipher_1.buf[..<4], &poly_key)
        internal_cipher_1.buf[4..].copy_from(tag[..])
        {
            let (_, mutable err_4) = b_1.write(internal_cipher_1.buf)
            if err_4 != nil {
                t.fatal(err_4)
            }
        }
        return b_1
    } } }
    for tc in tests {
        let mac = HMACSHA256
        let kr = &KexResult { hash: crypto::SHA1 }
        let algs = DirectionAlgorithms { cipher: tc.cipher, mac: mac, compression: COMPRESSION_NONE }
        let (client_2, mutable err_5) = new_packet_cipher(client_keys, algs, kr)
        if err_5 != nil {
            t.fatalf("newPacketCipher(client, %q, %q): %v", tc.cipher, mac, err_5)
        }
        let (server, _tmp_1) = new_packet_cipher(client_keys, algs, kr)
        err_5 = _tmp_1
        if err_5 != nil {
            t.fatalf("newPacketCipher(client, %q, %q): %v", tc.cipher, mac, err_5)
        }
        let b_2 = tc.construct_packet(client_2)
        let want_err = "ssh: empty packet"
        (_, err_5) = server.read_cipher_packet(0, b_2)
        if err_5 == nil {
            t.fatalf("readCipherPacket(%q, %q): didn't fail with empty packet", tc.cipher, mac)
        } else if err_5.error() != want_err {
            t.fatalf("readCipherPacket(%q, %q): unexpected error, got %q, want %q", tc.cipher, mac, err_5, want_err)
        }
    }
}
