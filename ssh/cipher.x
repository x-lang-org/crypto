// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import crypto.aes
import crypto.cipher
import crypto.des
import crypto.fips140
import crypto.rc4
import crypto.subtle
import encoding.binary
import errors
import fmt
import hash
import io
import slices
import "golang.org/x/crypto/chacha20"
import "golang.org/x/crypto/internal/poly1305"

const PACKET_SIZE_MULTIPLE = 16
// RFC 4253 section 6.1 defines a minimum packet size of 32768 that implementations
// MUST be able to process (plus a few more kilobytes for padding and mac). The RFC
// indicates implementations SHOULD be able to handle larger packet sizes, but then
// waffles on about reasonable limits.
//
// OpenSSH caps their maxPacket at 256kB so we choose to do
// the same. maxPacket is also used to ensure that uint32
// length fields do not overflow, so it should remain well
// below 4G.
const MAX_PACKET = 256 * 1024

// noneCipher implements cipher.Stream and provides no encryption. It is used
// by the transport before the first key-exchange.
struct NoneCipher {
}

export function (c: NoneCipher).xor_key_stream(dst: [byte], src: [byte]) {
    dst.copy_from(src)
}

function new_aesctr(key: [byte], iv: [byte]) -> (cipher::Stream, Error) {
    let (c, err) = aes::new_cipher(key)
    if err != nil {
        return (nil, err)
    }
    return (cipher::new_ctr(c, iv), nil)
}

function new_rc4(key: [byte], iv: [byte]) -> (cipher::Stream, Error) {
    return rc4::new_cipher(key)
}

struct CipherMode {
    key_size: integer,
    iv_size: integer,
    create: (key: [byte], iv: [byte], mac_key: [byte], algs: DirectionAlgorithms) -> (PacketCipher, Error),
}

function stream_cipher_mode(skip: integer, create_func: (key: [byte], iv: [byte]) -> (cipher::Stream, Error)) -> (key: [byte], iv: [byte], mac_key: [byte], algs: DirectionAlgorithms) -> (PacketCipher, Error) {
    return function(key: [byte], iv: [byte], mac_key: [byte], algs: DirectionAlgorithms) -> (PacketCipher, Error) {
        let (stream, err) = create_func(key, iv)
        if err != nil {
            return (nil, err)
        }
        let mutable stream_dump: [byte] = nil
        if skip > 0 {
            stream_dump = ([byte])::with_length(512)
        }
        {
            let mutable remaining_to_dump = skip
            while remaining_to_dump > 0 {
                let mutable dump_this_time = remaining_to_dump
                if dump_this_time > stream_dump.length() {
                    dump_this_time = stream_dump.length()
                }
                stream.xor_key_stream(stream_dump[..<dump_this_time], stream_dump[..<dump_this_time])
                remaining_to_dump -= dump_this_time
            }
        }
        let mac = mac_modes[algs.mac].new(mac_key)
        return (&StreamPacketCipher { mac: mac, etm: mac_modes[algs.mac].etm, mac_result: ([byte])::with_length(mac.size()), cipher: stream }, nil)
    }
}

// cipherModes documents properties of supported ciphers. Ciphers not included
// are not supported and will not be negotiated, even if explicitly configured.
// When FIPS mode is enabled, only FIPS-approved algorithms are included.
let mutable cipher_modes = ({string: &CipherMode})::new()

function init() {
    cipher_modes[CIPHER_AES128_CTR] = &CipherMode { key_size: 16, iv_size: aes::BLOCK_SIZE, create: stream_cipher_mode(0, new_aesctr) }
    cipher_modes[CIPHER_AES192_CTR] = &CipherMode { key_size: 24, iv_size: aes::BLOCK_SIZE, create: stream_cipher_mode(0, new_aesctr) }
    cipher_modes[CIPHER_AES256_CTR] = &CipherMode { key_size: 32, iv_size: aes::BLOCK_SIZE, create: stream_cipher_mode(0, new_aesctr) }
    cipher_modes[CIPHER_AES128_GCM] = &CipherMode { key_size: 16, iv_size: 12, create: new_gcm_cipher }
    cipher_modes[CIPHER_AES256_GCM] = &CipherMode { key_size: 32, iv_size: 12, create: new_gcm_cipher }
    if fips140::enabled() {
        default_ciphers = slices::delete_func(default_ciphers, function(algo: string) -> boolean {
            let (_, ok) = cipher_modes[algo]
            return not ok
        })
        return
    }
    cipher_modes[CIPHER_CHA_CHA20_POLY1305] = &CipherMode { key_size: 64, iv_size: 0, create: new_cha_cha20_cipher }
    cipher_modes[INSECURE_CIPHER_RC4128] = &CipherMode { key_size: 16, iv_size: 0, create: stream_cipher_mode(1536, new_rc4) }
    cipher_modes[INSECURE_CIPHER_RC4256] = &CipherMode { key_size: 32, iv_size: 0, create: stream_cipher_mode(1536, new_rc4) }
    cipher_modes[INSECURE_CIPHER_RC4] = &CipherMode { key_size: 16, iv_size: 0, create: stream_cipher_mode(0, new_rc4) }
    cipher_modes[INSECURE_CIPHER_AES128_CBC] = &CipherMode { key_size: 16, iv_size: aes::BLOCK_SIZE, create: new_aescbc_cipher }
    cipher_modes[INSECURE_CIPHER_TRIPLE_DESCBC] = &CipherMode { key_size: 24, iv_size: des::BLOCK_SIZE, create: new_triple_descbc_cipher }
}

// prefixLen is the length of the packet prefix that contains the packet length
// and number of padding bytes.
const PREFIX_LEN = 5

// streamPacketCipher is a packetCipher using a stream cipher.
struct StreamPacketCipher {
    mac: hash::Hash,
    cipher: cipher::Stream,
    etm: boolean,
    prefix: [byte; PREFIX_LEN],
    seq_num_bytes: [byte; 4],
    padding: [byte; 2 * PACKET_SIZE_MULTIPLE],
    packet_data: [byte],
    mac_result: [byte],
}

// readCipherPacket reads and decrypt a single packet from the reader argument.
function (mutable s: &StreamPacketCipher).read_cipher_packet(seq_num: uint32, r: io::Reader) -> ([byte], Error) {
    {
        let (_, err) = io::read_full(r, s.prefix[..])
        if err != nil {
            return (nil, err)
        }
    }
    let encrypted_padding_length: [byte; 1] = ([byte; 1])::zero()
    if (s.mac != nil) and s.etm {
        encrypted_padding_length[..].copy_from(s.prefix[4..<5])
        s.cipher.xor_key_stream(s.prefix[4..<5], s.prefix[4..<5])
    } else {
        s.cipher.xor_key_stream(s.prefix[..], s.prefix[..])
    }
    let length = binary::big_endian.uint32(s.prefix[0..<4])
    let padding_length = (s.prefix[4] as uint32)
    let mutable mac_size: uint32 = 0
    if s.mac != nil {
        s.mac.reset()
        binary::big_endian.put_uint32(s.seq_num_bytes[..], seq_num)
        s.mac.write(s.seq_num_bytes[..])
        if s.etm {
            s.mac.write(s.prefix[..<4])
            s.mac.write(encrypted_padding_length[..])
        } else {
            s.mac.write(s.prefix[..])
        }
        mac_size = (s.mac.size() as uint32)
    }
    if length <= (padding_length + 1) {
        return (nil, errors::new("ssh: invalid packet length, packet too small"))
    }
    if length > MAX_PACKET {
        return (nil, errors::new("ssh: invalid packet length, packet too large"))
    }
    if (s.packet_data.capacity() as uint32) < ((length - 1) + mac_size) {
        s.packet_data = ([byte])::with_length((length - 1) + mac_size)
    } else {
        s.packet_data = s.packet_data[..<(length - 1) + mac_size]
    }
    {
        let (_, err_1) = io::read_full(r, s.packet_data)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    let mac = s.packet_data[length - 1..]
    let data = s.packet_data[..<length - 1]
    if (s.mac != nil) and s.etm {
        s.mac.write(data)
    }
    s.cipher.xor_key_stream(data, data)
    if s.mac != nil {
        if not s.etm {
            s.mac.write(data)
        }
        s.mac_result = s.mac.sum(s.mac_result[..<0])
        if subtle::constant_time_compare(s.mac_result, mac) != 1 {
            return (nil, errors::new("ssh: MAC failure"))
        }
    }
    return (s.packet_data[..<length - padding_length - 1], nil)
}

// writeCipherPacket encrypts and sends a packet of data to the writer argument
function (mutable s: &StreamPacketCipher).write_cipher_packet(seq_num: uint32, w: io::Writer, rand: io::Reader, packet: [byte]) -> Error {
    if packet.length() > MAX_PACKET {
        return errors::new("ssh: packet too large")
    }
    let mutable aadlen = 0
    if (s.mac != nil) and s.etm {
        aadlen = 4
    }
    let mutable padding_length = PACKET_SIZE_MULTIPLE - (((PREFIX_LEN + packet.length()) - aadlen) % PACKET_SIZE_MULTIPLE)
    if padding_length < 4 {
        padding_length += PACKET_SIZE_MULTIPLE
    }
    let length = packet.length() + 1 + padding_length
    binary::big_endian.put_uint32(s.prefix[..], (length as uint32))
    s.prefix[4] = (padding_length as byte)
    let padding = s.padding[..<padding_length]
    {
        let (_, err) = io::read_full(rand, padding)
        if err != nil {
            return err
        }
    }
    if s.mac != nil {
        s.mac.reset()
        binary::big_endian.put_uint32(s.seq_num_bytes[..], seq_num)
        s.mac.write(s.seq_num_bytes[..])
        if s.etm {
            s.cipher.xor_key_stream(s.prefix[4..<5], s.prefix[4..<5])
        }
        s.mac.write(s.prefix[..])
        if not s.etm {
            s.mac.write(packet)
            s.mac.write(padding)
        }
    }
    if not ((s.mac != nil) and s.etm) {
        s.cipher.xor_key_stream(s.prefix[..], s.prefix[..])
    }
    s.cipher.xor_key_stream(packet, packet)
    s.cipher.xor_key_stream(padding, padding)
    if (s.mac != nil) and s.etm {
        s.mac.write(packet)
        s.mac.write(padding)
    }
    {
        let (_, err_1) = w.write(s.prefix[..])
        if err_1 != nil {
            return err_1
        }
    }
    {
        let (_, err_2) = w.write(packet)
        if err_2 != nil {
            return err_2
        }
    }
    {
        let (_, err_3) = w.write(padding)
        if err_3 != nil {
            return err_3
        }
    }
    if s.mac != nil {
        s.mac_result = s.mac.sum(s.mac_result[..<0])
        {
            let (_, err_4) = w.write(s.mac_result)
            if err_4 != nil {
                return err_4
            }
        }
    }
    return nil
}

struct GcmCipher {
    aead: cipher::AEAD,
    prefix: [byte; 4],
    iv: [byte],
    buf: [byte],
}

function new_gcm_cipher(key: [byte], iv: [byte], unused_mac_key: [byte], unused_algs: DirectionAlgorithms) -> (PacketCipher, Error) {
    let (c, mutable err) = aes::new_cipher(key)
    if err != nil {
        return (nil, err)
    }
    let (aead, _tmp) = cipher::new_gcm(c)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    return (&GcmCipher { aead: aead, iv: iv }, nil)
}

const GCM_TAG_SIZE = 16

function (mutable c: &GcmCipher).write_cipher_packet(seq_num: uint32, w: io::Writer, rand: io::Reader, packet: [byte]) -> Error {
    let mutable padding = ((PACKET_SIZE_MULTIPLE - ((1 + packet.length()) % PACKET_SIZE_MULTIPLE)) as byte)
    if padding < 4 {
        padding += PACKET_SIZE_MULTIPLE
    }
    let length = ((packet.length() + (padding as integer) + 1) as uint32)
    binary::big_endian.put_uint32(c.prefix[..], length)
    {
        let (_, err) = w.write(c.prefix[..])
        if err != nil {
            return err
        }
    }
    if c.buf.capacity() < (length as integer) {
        c.buf = ([byte])::with_length(length)
    } else {
        c.buf = c.buf[..<length]
    }
    c.buf[0] = padding
    c.buf[1..].copy_from(packet)
    {
        let (_, err_1) = io::read_full(rand, c.buf[1 + packet.length()..])
        if err_1 != nil {
            return err_1
        }
    }
    c.buf = c.aead.seal(c.buf[..<0], c.iv, c.buf, c.prefix[..])
    {
        let (_, err_2) = w.write(c.buf)
        if err_2 != nil {
            return err_2
        }
    }
    c.inc_iv()
    return nil
}

function (mutable c: &GcmCipher).inc_iv() {
    {
        let mutable i = 4 + 7
        while i >= 4 {
            c.iv[i] += 1
            if c.iv[i] != 0 {
                break
            }
            i -= 1
        }
    }
}

function (mutable c: &GcmCipher).read_cipher_packet(seq_num: uint32, r: io::Reader) -> ([byte], Error) {
    {
        let (_, err) = io::read_full(r, c.prefix[..])
        if err != nil {
            return (nil, err)
        }
    }
    let length = binary::big_endian.uint32(c.prefix[..])
    if length > MAX_PACKET {
        return (nil, errors::new("ssh: max packet length exceeded"))
    }
    if c.buf.capacity() < ((length + GCM_TAG_SIZE) as integer) {
        c.buf = ([byte])::with_length(length + GCM_TAG_SIZE)
    } else {
        c.buf = c.buf[..<length + GCM_TAG_SIZE]
    }
    {
        let (_, err_1) = io::read_full(r, c.buf)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    let (mutable plain, err_2) = c.aead.open(c.buf[..<0], c.iv, c.buf, c.prefix[..])
    if err_2 != nil {
        return (nil, err_2)
    }
    c.inc_iv()
    if plain.length() == 0 {
        return (nil, errors::new("ssh: empty packet"))
    }
    let padding = plain[0]
    if padding < 4 {
        return (nil, fmt::errorf("ssh: illegal padding %d", padding))
    }
    if ((padding as integer) + 1) >= plain.length() {
        return (nil, fmt::errorf("ssh: padding %d too large", padding))
    }
    plain = plain[1..<length - (padding as uint32)]
    return (plain, nil)
}

// cbcCipher implements the CBC ciphers defined in RFC 4253 section 6.1, in
// MAC-then-encrypt mode and, for the *-etm@openssh.com MACs, in the
// encrypt-then-MAC mode defined in [PROTOCOL], section 1.5.
//
//	0               4                prefixLen                   macStart
//	|               |                |                           |
//	+---------------+----------------+---------+-----------------+-----------+
//	| packet_length | padding_length | payload | random padding  |    mac    |
//	+---------------+----------------+---------+-----------------+-----------+
//	                |<--------- length = packet_length --------->|< macSize >|
//	                                           |< paddingLength >|
//	|<-------------------------- entirePacketSize -------------------------->|
//
//	MAC-then-encrypt (encStart = 0)
//	|<----------------------- encLength ------------------------>|
//	|<-------------- MAC'd (seqNum || plaintext) --------------->|
//
//	encrypt-then-MAC (encStart = 4)
//	                |<--------------- encLength ---------------->|
//	|<-------------- MAC'd (seqNum || ciphertext) -------------->|
//
// encLength is always a multiple of effectiveBlockSize, and in ETM mode the
// packet_length field is not part of it. The padding is only trustworthy once
// the MAC has been verified.
struct CbcCipher {
    mac: hash::Hash,
    mac_size: uint32,
    etm: boolean,
    decrypter: cipher::BlockMode,
    encrypter: cipher::BlockMode,
    seq_num_bytes: [byte; 4],
    packet_data: [byte],
    mac_result: [byte],
    oracle_camouflage: uint32,
}

function new_cbc_cipher(c: cipher::Block, _: [byte], iv: [byte], mac_key: [byte], algs: DirectionAlgorithms) -> (PacketCipher, Error) {
    let mac_mode = mac_modes[algs.mac]
    if mac_mode == nil {
        return (nil, fmt::errorf("ssh: unsupported MAC %v", algs.mac))
    }
    let mac = mac_mode.new(mac_key)
    let cbc = &CbcCipher { mac: mac, mac_size: (mac.size() as uint32), etm: mac_mode.etm, decrypter: cipher::new_cbc_decrypter(c, iv), encrypter: cipher::new_cbc_encrypter(c, iv), packet_data: ([byte])::with_length(1024) }
    return (cbc, nil)
}

function new_aescbc_cipher(key: [byte], iv: [byte], mac_key: [byte], algs: DirectionAlgorithms) -> (PacketCipher, Error) {
    let (c, mutable err) = aes::new_cipher(key)
    if err != nil {
        return (nil, err)
    }
    let (cbc, _tmp) = new_cbc_cipher(c, key, iv, mac_key, algs)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    return (cbc, nil)
}

function new_triple_descbc_cipher(key: [byte], iv: [byte], mac_key: [byte], algs: DirectionAlgorithms) -> (PacketCipher, Error) {
    let (c, mutable err) = des::new_triple_des_cipher(key)
    if err != nil {
        return (nil, err)
    }
    let (cbc, _tmp) = new_cbc_cipher(c, key, iv, mac_key, algs)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    return (cbc, nil)
}

const CBC_MIN_PACKET_SIZE_MULTIPLE = 8
const CBC_MIN_PACKET_SIZE = 16
const CBC_MIN_PADDING_SIZE = 4

// cbcError represents a verification error that may leak information.
type CbcError = string

export function (e: CbcError).error() -> string {
    return (e as string)
}

function (c: &CbcCipher).read_cipher_packet(seq_num: uint32, r: io::Reader) -> ([byte], Error) {
    let (p, err) = c.read_cipher_packet_leaky(seq_num, r)
    {
        let (_, ok) = try_as<CbcError>(err)
        if ok {
            io::copy_n(io::discard, r, (c.oracle_camouflage as int64))
        }
    }
    return (p, err)
}

function (mutable c: &CbcCipher).read_cipher_packet_leaky(seq_num: uint32, r: io::Reader) -> ([byte], Error) {
    let block_size = c.decrypter.block_size()
    let effective_block_size = (max(CBC_MIN_PACKET_SIZE_MULTIPLE, block_size) as uint32)
    let mutable enc_start = (0 as uint32)
    let mutable min_enc_length = (max(CBC_MIN_PACKET_SIZE, block_size) as uint32)
    if c.etm {
        enc_start = 4
        min_enc_length = effective_block_size
    }
    let header_enc_length = PREFIX_LEN - enc_start
    let first_block_length = enc_start + ((((header_enc_length + (block_size as uint32)) - 1) / (block_size as uint32)) * (block_size as uint32))
    let first_block = c.packet_data[..<first_block_length]
    {
        let (_, err) = io::read_full(r, first_block)
        if err != nil {
            return (nil, err)
        }
    }
    c.oracle_camouflage = (MAX_PACKET + 4 + c.mac_size) - first_block_length
    c.mac.reset()
    binary::big_endian.put_uint32(c.seq_num_bytes[..], seq_num)
    c.mac.write(c.seq_num_bytes[..])
    let mutable length: uint32 = 0
    if c.etm {
        length = binary::big_endian.uint32(first_block[..<enc_start])
        c.mac.write(first_block[..<enc_start])
        c.mac.write(first_block[enc_start..])
        c.decrypter.crypt_blocks(first_block[enc_start..], first_block[enc_start..])
    } else {
        c.decrypter.crypt_blocks(first_block, first_block)
        length = binary::big_endian.uint32(first_block[..<4])
    }
    if length > MAX_PACKET {
        return (nil, ("ssh: packet too large" as CbcError))
    }
    let enc_length = (4 + length) - enc_start
    if enc_length < min_enc_length {
        return (nil, ("ssh: packet too small" as CbcError))
    }
    if (enc_length % effective_block_size) != 0 {
        return (nil, ("ssh: invalid packet length multiple" as CbcError))
    }
    let padding_length = (first_block[4] as uint32)
    if not c.etm {
        if (padding_length < CBC_MIN_PADDING_SIZE) or (length <= (padding_length + 1)) {
            return (nil, ("ssh: invalid packet length" as CbcError))
        }
    }
    let mac_start = enc_start + enc_length
    let entire_packet_size = mac_start + c.mac_size
    if (c.packet_data.capacity() as uint32) < entire_packet_size {
        c.packet_data = ([byte])::with_length(entire_packet_size)
        c.packet_data.copy_from(first_block)
    } else {
        c.packet_data = c.packet_data[..<entire_packet_size]
    }
    let (n, err_1) = io::read_full(r, c.packet_data[first_block_length..])
    if err_1 != nil {
        return (nil, err_1)
    }
    c.oracle_camouflage -= (n as uint32)
    let remaining_crypted = c.packet_data[first_block_length..<mac_start]
    if c.etm {
        c.mac.write(remaining_crypted)
    }
    c.decrypter.crypt_blocks(remaining_crypted, remaining_crypted)
    if not c.etm {
        c.mac.write(c.packet_data[..<mac_start])
    }
    c.mac_result = c.mac.sum(c.mac_result[..<0])
    if subtle::constant_time_compare(c.mac_result, c.packet_data[mac_start..]) != 1 {
        return (nil, ("ssh: MAC failure" as CbcError))
    }
    if c.etm {
        if (padding_length < CBC_MIN_PADDING_SIZE) or (length <= (padding_length + 1)) {
            return (nil, ("ssh: invalid packet length" as CbcError))
        }
    }
    return (c.packet_data[PREFIX_LEN..<mac_start - padding_length], nil)
}

function (mutable c: &CbcCipher).write_cipher_packet(seq_num: uint32, w: io::Writer, rand: io::Reader, payload: [byte]) -> Error {
    let block_size = c.encrypter.block_size()
    let effective_block_size = (max(CBC_MIN_PACKET_SIZE_MULTIPLE, block_size) as uint32)
    let mutable enc_start = (0 as uint32)
    if c.etm {
        enc_start = 4
    }
    let mutable enc_length = (max((PREFIX_LEN - (enc_start as integer)) + payload.length() + CBC_MIN_PADDING_SIZE, CBC_MIN_PACKET_SIZE - (enc_start as integer)) as uint32)
    enc_length = (((enc_length + effective_block_size) - 1) / effective_block_size) * effective_block_size
    let length = (enc_start + enc_length) - 4
    let padding_length = (length as integer) - (1 + payload.length())
    let mac_start = enc_start + enc_length
    let entire_packet_size = mac_start + c.mac_size
    if (c.packet_data.capacity() as uint32) < entire_packet_size {
        c.packet_data = ([byte])::with_length_and_capacity(mac_start, entire_packet_size)
    } else {
        c.packet_data = c.packet_data[..<mac_start]
    }
    let mutable p = c.packet_data
    binary::big_endian.put_uint32(p, length)
    p = p[4..]
    p[0] = (padding_length as byte)
    p = p[1..]
    p.copy_from(payload)
    p = p[payload.length()..]
    {
        let (_, err) = io::read_full(rand, p)
        if err != nil {
            return err
        }
    }
    c.mac.reset()
    binary::big_endian.put_uint32(c.seq_num_bytes[..], seq_num)
    c.mac.write(c.seq_num_bytes[..])
    if c.etm {
        c.mac.write(c.packet_data[..<enc_start])
        c.encrypter.crypt_blocks(c.packet_data[enc_start..], c.packet_data[enc_start..])
        c.mac.write(c.packet_data[enc_start..])
    } else {
        c.mac.write(c.packet_data)
        c.encrypter.crypt_blocks(c.packet_data, c.packet_data)
    }
    c.packet_data = c.mac.sum(c.packet_data)
    {
        let (_, err_1) = w.write(c.packet_data)
        if err_1 != nil {
            return err_1
        }
    }
    return nil
}

// chacha20Poly1305Cipher implements the chacha20-poly1305@openssh.com
// AEAD, which is described here:
//
//	https://tools.ietf.org/html/draft-josefsson-ssh-chacha20-poly1305-openssh-00
//
// the methods here also implement padding, which RFC 4253 Section 6
// also requires of stream ciphers.
struct Chacha20Poly1305Cipher {
    length_key: [byte; 32],
    content_key: [byte; 32],
    buf: [byte],
}

function new_cha_cha20_cipher(key: [byte], unused_iv: [byte], unused_mac_key: [byte], unused_algs: DirectionAlgorithms) -> (PacketCipher, Error) {
    if key.length() != 64 {
        panic(key.length())
    }
    let c = &Chacha20Poly1305Cipher { buf: ([byte])::with_length(256) }
    c.content_key[..].copy_from(key[..<32])
    c.length_key[..].copy_from(key[32..])
    return (c, nil)
}

function (mutable c: &Chacha20Poly1305Cipher).read_cipher_packet(seq_num: uint32, r: io::Reader) -> ([byte], Error) {
    let nonce = ([byte])::with_length(12)
    binary::big_endian.put_uint32(nonce[8..], seq_num)
    let (s, mutable err) = chacha20::new_unauthenticated_cipher(c.content_key[..], nonce)
    if err != nil {
        return (nil, err)
    }
    let poly_key: [byte; 32] = ([byte; 32])::zero()
    let discard_buf: [byte; 32] = ([byte; 32])::zero()
    s.xor_key_stream(poly_key[..], poly_key[..])
    s.xor_key_stream(discard_buf[..], discard_buf[..])
    let encrypted_length = c.buf[..<4]
    {
        let (_, mutable err_1) = io::read_full(r, encrypted_length)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    let len_bytes: [byte; 4] = ([byte; 4])::zero()
    let (ls, _tmp) = chacha20::new_unauthenticated_cipher(c.length_key[..], nonce)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    ls.xor_key_stream(len_bytes[..], encrypted_length)
    let length = binary::big_endian.uint32(len_bytes[..])
    if length > MAX_PACKET {
        return (nil, errors::new("ssh: invalid packet length, packet too large"))
    }
    let content_end = 4 + length
    let packet_end = content_end + poly1305::TAG_SIZE
    if (c.buf.capacity() as uint32) < packet_end {
        c.buf = ([byte])::with_length(packet_end)
        c.buf[..].copy_from(encrypted_length)
    } else {
        c.buf = c.buf[..<packet_end]
    }
    {
        let (_, mutable err_2) = io::read_full(r, c.buf[4..<packet_end])
        if err_2 != nil {
            return (nil, err_2)
        }
    }
    let mac: [byte; poly1305::TAG_SIZE] = ([byte; poly1305::TAG_SIZE])::zero()
    mac[..].copy_from(c.buf[content_end..<packet_end])
    if not poly1305::verify(&mac, c.buf[..<content_end], &poly_key) {
        return (nil, errors::new("ssh: MAC failure"))
    }
    let mutable plain = c.buf[4..<content_end]
    s.xor_key_stream(plain, plain)
    if plain.length() == 0 {
        return (nil, errors::new("ssh: empty packet"))
    }
    let padding = plain[0]
    if padding < 4 {
        return (nil, fmt::errorf("ssh: illegal padding %d", padding))
    }
    if ((padding as integer) + 1) >= plain.length() {
        return (nil, fmt::errorf("ssh: padding %d too large", padding))
    }
    plain = plain[1..<plain.length() - (padding as integer)]
    return (plain, nil)
}

function (mutable c: &Chacha20Poly1305Cipher).write_cipher_packet(seq_num: uint32, w: io::Writer, rand: io::Reader, payload: [byte]) -> Error {
    let nonce = ([byte])::with_length(12)
    binary::big_endian.put_uint32(nonce[8..], seq_num)
    let (s, mutable err) = chacha20::new_unauthenticated_cipher(c.content_key[..], nonce)
    if err != nil {
        return err
    }
    let poly_key: [byte; 32] = ([byte; 32])::zero()
    let discard_buf: [byte; 32] = ([byte; 32])::zero()
    s.xor_key_stream(poly_key[..], poly_key[..])
    s.xor_key_stream(discard_buf[..], discard_buf[..])
    const PACKET_SIZE_MULTIPLE_1 = 8
    let mutable padding = PACKET_SIZE_MULTIPLE_1 - ((1 + payload.length()) % PACKET_SIZE_MULTIPLE_1)
    if padding < 4 {
        padding += PACKET_SIZE_MULTIPLE_1
    }
    let total_length = 4 + 1 + payload.length() + padding + poly1305::TAG_SIZE
    if c.buf.capacity() < total_length {
        c.buf = ([byte])::with_length(total_length)
    } else {
        c.buf = c.buf[..<total_length]
    }
    binary::big_endian.put_uint32(c.buf, ((1 + payload.length() + padding) as uint32))
    let (ls, _tmp) = chacha20::new_unauthenticated_cipher(c.length_key[..], nonce)
    err = _tmp
    if err != nil {
        return err
    }
    ls.xor_key_stream(c.buf, c.buf[..<4])
    c.buf[4] = (padding as byte)
    c.buf[5..].copy_from(payload)
    let packet_end = 5 + payload.length() + padding
    {
        let (_, mutable err_1) = io::read_full(rand, c.buf[5 + payload.length()..<packet_end])
        if err_1 != nil {
            return err_1
        }
    }
    s.xor_key_stream(c.buf[4..], c.buf[4..<packet_end])
    let mac: [byte; poly1305::TAG_SIZE] = ([byte; poly1305::TAG_SIZE])::zero()
    poly1305::sum(&mac, c.buf[..<packet_end], &poly_key)
    c.buf[packet_end..].copy_from(mac[..])
    {
        let (_, mutable err_2) = w.write(c.buf)
        if err_2 != nil {
            return err_2
        }
    }
    return nil
}
