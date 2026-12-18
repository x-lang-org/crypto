// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import crypto
import crypto.fips140
import crypto.rand
import fmt
import io
import math
import slices
import sync
import crypto.sha1 as _
import crypto.sha256 as _
import crypto.sha512 as _

// These are string constants in the SSH protocol.
const COMPRESSION_NONE = "none"
const SERVICE_USER_AUTH = "ssh-userauth"
const SERVICE_SSH = "ssh-connection"

// The ciphers currently or previously implemented by this library, to use in
// [Config.Ciphers]. For a list, see the [Algorithms.Ciphers] returned by
// [SupportedAlgorithms] or [InsecureAlgorithms].
export const CIPHER_AES128_GCM = "aes128-gcm@openssh.com"
export const CIPHER_AES256_GCM = "aes256-gcm@openssh.com"
export const CIPHER_CHA_CHA20_POLY1305 = "chacha20-poly1305@openssh.com"
export const CIPHER_AES128_CTR = "aes128-ctr"
export const CIPHER_AES192_CTR = "aes192-ctr"
export const CIPHER_AES256_CTR = "aes256-ctr"
export const INSECURE_CIPHER_AES128_CBC = "aes128-cbc"
export const INSECURE_CIPHER_TRIPLE_DESCBC = "3des-cbc"
export const INSECURE_CIPHER_RC4 = "arcfour"
export const INSECURE_CIPHER_RC4128 = "arcfour128"
export const INSECURE_CIPHER_RC4256 = "arcfour256"

// The key exchanges currently or previously implemented by this library, to use
// in [Config.KeyExchanges]. For a list, see the
// [Algorithms.KeyExchanges] returned by [SupportedAlgorithms] or
// [InsecureAlgorithms].
export const INSECURE_KEY_EXCHANGE_DH1_SHA1 = "diffie-hellman-group1-sha1"
export const INSECURE_KEY_EXCHANGE_DH14_SHA1 = "diffie-hellman-group14-sha1"
export const KEY_EXCHANGE_DH14_SHA256 = "diffie-hellman-group14-sha256"
export const KEY_EXCHANGE_DH16_SHA512 = "diffie-hellman-group16-sha512"
export const KEY_EXCHANGE_ECDHP256 = "ecdh-sha2-nistp256"
export const KEY_EXCHANGE_ECDHP384 = "ecdh-sha2-nistp384"
export const KEY_EXCHANGE_ECDHP521 = "ecdh-sha2-nistp521"
export const KEY_EXCHANGE_CURVE25519 = "curve25519-sha256"
export const INSECURE_KEY_EXCHANGE_DHGEXSHA1 = "diffie-hellman-group-exchange-sha1"
export const KEY_EXCHANGE_DHGEXSHA256 = "diffie-hellman-group-exchange-sha256"
// KeyExchangeMLKEM768X25519 is supported from Go 1.24.
export const KEY_EXCHANGE_MLKEM768_X25519 = "mlkem768x25519-sha256"
// An alias for KeyExchangeCurve25519SHA256. This kex ID will be added if
// KeyExchangeCurve25519SHA256 is requested for backward compatibility with
// OpenSSH versions up to 7.2.
const KEY_EXCHANGE_CURVE25519_LIB_SSH = "curve25519-sha256@libssh.org"

// The message authentication code (MAC) currently or previously implemented by
// this library, to use in [Config.MACs]. For a list, see the
// [Algorithms.MACs] returned by [SupportedAlgorithms] or
// [InsecureAlgorithms].
export const HMACSHA256_ETM = "hmac-sha2-256-etm@openssh.com"
export const HMACSHA512_ETM = "hmac-sha2-512-etm@openssh.com"
export const HMACSHA256 = "hmac-sha2-256"
export const HMACSHA512 = "hmac-sha2-512"
export const HMACSHA1 = "hmac-sha1"
export const INSECURE_HMACSHA196 = "hmac-sha1-96"

// supportedKexAlgos specifies key-exchange algorithms implemented by this
// package in preference order, excluding those with security issues.
let supported_kex_algos = ([string]) { KEY_EXCHANGE_MLKEM768_X25519, KEY_EXCHANGE_ECDHP384, KEY_EXCHANGE_ECDHP521, KEY_EXCHANGE_CURVE25519, KEY_EXCHANGE_ECDHP256, KEY_EXCHANGE_DH14_SHA256, KEY_EXCHANGE_DH16_SHA512, KEY_EXCHANGE_DHGEXSHA256 }
// defaultKexAlgos specifies the default preference for key-exchange
// algorithms in preference order.
let mutable default_kex_algos = ([string]) { KEY_EXCHANGE_MLKEM768_X25519, KEY_EXCHANGE_ECDHP384, KEY_EXCHANGE_ECDHP521, KEY_EXCHANGE_CURVE25519, KEY_EXCHANGE_ECDHP256, KEY_EXCHANGE_DH14_SHA256, INSECURE_KEY_EXCHANGE_DH14_SHA1 }
// insecureKexAlgos specifies key-exchange algorithms implemented by this
// package and which have security issues.
let insecure_kex_algos = ([string]) { INSECURE_KEY_EXCHANGE_DH14_SHA1, INSECURE_KEY_EXCHANGE_DH1_SHA1, INSECURE_KEY_EXCHANGE_DHGEXSHA1 }
// supportedCiphers specifies cipher algorithms implemented by this package
// in preference order, excluding those with security issues.
let supported_ciphers = ([string]) { CIPHER_AES128_GCM, CIPHER_AES256_GCM, CIPHER_CHA_CHA20_POLY1305, CIPHER_AES128_CTR, CIPHER_AES192_CTR, CIPHER_AES256_CTR }
// defaultCiphers specifies the default preference for ciphers algorithms
// in preference order.
let mutable default_ciphers = supported_ciphers
// insecureCiphers specifies cipher algorithms implemented by this
// package and which have security issues.
let insecure_ciphers = ([string]) { INSECURE_CIPHER_AES128_CBC, INSECURE_CIPHER_TRIPLE_DESCBC, INSECURE_CIPHER_RC4256, INSECURE_CIPHER_RC4128, INSECURE_CIPHER_RC4 }
// supportedMACs specifies MAC algorithms implemented by this package in
// preference order, excluding those with security issues.
let mutable supported_ma_cs = ([string]) { HMACSHA256_ETM, HMACSHA512_ETM, HMACSHA256, HMACSHA512, HMACSHA1 }
// defaultMACs specifies the default preference for MAC algorithms in
// preference order.
let mutable default_ma_cs = ([string]) { HMACSHA256_ETM, HMACSHA512_ETM, HMACSHA256, HMACSHA512, HMACSHA1, INSECURE_HMACSHA196 }
// insecureMACs specifies MAC algorithms implemented by this
// package and which have security issues.
let insecure_ma_cs = ([string]) { INSECURE_HMACSHA196 }
// supportedHostKeyAlgos specifies the supported host-key algorithms (i.e.
// methods of authenticating servers) implemented by this package in
// preference order, excluding those with security issues.
let mutable supported_host_key_algos = ([string]) { CERT_ALGO_RSASHA256V01, CERT_ALGO_RSASHA512V01, CERT_ALGO_ECDSA256V01, CERT_ALGO_ECDSA384V01, CERT_ALGO_ECDSA521V01, CERT_ALGO_ED25519V01, KEY_ALGO_RSASHA256, KEY_ALGO_RSASHA512, KEY_ALGO_ECDSA256, KEY_ALGO_ECDSA384, KEY_ALGO_ECDSA521, KEY_ALGO_ED25519 }
// defaultHostKeyAlgos specifies the default preference for host-key
// algorithms in preference order.
let mutable default_host_key_algos = ([string]) { CERT_ALGO_RSASHA256V01, CERT_ALGO_RSASHA512V01, CERT_ALGO_RS_AV01, CERT_ALGO_ECDSA256V01, CERT_ALGO_ECDSA384V01, CERT_ALGO_ECDSA521V01, CERT_ALGO_ED25519V01, KEY_ALGO_ECDSA256, KEY_ALGO_ECDSA384, KEY_ALGO_ECDSA521, KEY_ALGO_RSASHA256, KEY_ALGO_RSASHA512, KEY_ALGO_RSA, KEY_ALGO_ED25519 }
// insecureHostKeyAlgos specifies host-key algorithms implemented by this
// package and which have security issues.
let insecure_host_key_algos = ([string]) { KEY_ALGO_RSA, CERT_ALGO_RS_AV01 }
// supportedPubKeyAuthAlgos specifies the supported client public key
// authentication algorithms. Note that this doesn't include certificate
// types since those use the underlying algorithm. Order is irrelevant.
let mutable supported_pub_key_auth_algos = ([string]) { KEY_ALGO_ED25519, KEY_ALGO_SKED25519, KEY_ALGO_SKECDSA256, KEY_ALGO_ECDSA256, KEY_ALGO_ECDSA384, KEY_ALGO_ECDSA521, KEY_ALGO_RSASHA256, KEY_ALGO_RSASHA512 }
// defaultPubKeyAuthAlgos specifies the preferred client public key
// authentication algorithms. This list is sent to the client if it supports
// the server-sig-algs extension. Order is irrelevant.
let mutable default_pub_key_auth_algos = ([string]) { KEY_ALGO_ED25519, KEY_ALGO_SKED25519, KEY_ALGO_SKECDSA256, KEY_ALGO_ECDSA256, KEY_ALGO_ECDSA384, KEY_ALGO_ECDSA521, KEY_ALGO_RSASHA256, KEY_ALGO_RSASHA512, KEY_ALGO_RSA }
// insecurePubKeyAuthAlgos specifies client public key authentication
// algorithms implemented by this package and which have security issues.
let insecure_pub_key_auth_algos = ([string]) { KEY_ALGO_RSA }

// NegotiatedAlgorithms defines algorithms negotiated between client and server.
export struct NegotiatedAlgorithms {
    export key_exchange: string `json:"KeyExchange" xml:"KeyExchange,xdefault"`,
    export host_key: string `json:"HostKey" xml:"HostKey,xdefault"`,
    export read: DirectionAlgorithms `json:"Read" xml:"Read,xdefault"`,
    export write: DirectionAlgorithms `json:"Write" xml:"Write,xdefault"`,
}

// Algorithms defines a set of algorithms that can be configured in the client
// or server config for negotiation during a handshake.
export struct Algorithms {
    export key_exchanges: [string] `json:"KeyExchanges" xml:"KeyExchanges,xdefault"`,
    export ciphers: [string] `json:"Ciphers" xml:"Ciphers,xdefault"`,
    export ma_cs: [string] `json:"MACs" xml:"MACs,xdefault"`,
    export host_keys: [string] `json:"HostKeys" xml:"HostKeys,xdefault"`,
    export public_key_auths: [string] `json:"PublicKeyAuths" xml:"PublicKeyAuths,xdefault"`,
}

// withMLDSAHostKeyAlgos returns algos with the ML-DSA certificate algorithms
// after the other certificate algorithms, and the ML-DSA key algorithms last.
function with_mldsa_host_key_algos(algos: [string]) -> [string] {
    let mutable i = slices::index_func(algos, function(algo: string) -> boolean {
        let (_, is_cert) = cert_key_algo_names[algo]
        return not is_cert
    })
    if i < 0 {
        i = algos.length()
    }
    return slices::concat(algos[..<i], mldsa_cert_algos, algos[i..], mldsa_key_algos)
}

function init() {
    supported_host_key_algos = with_mldsa_host_key_algos(supported_host_key_algos)
    default_host_key_algos = with_mldsa_host_key_algos(default_host_key_algos)
    supported_pub_key_auth_algos = slices::concat(supported_pub_key_auth_algos, mldsa_key_algos)
    default_pub_key_auth_algos = slices::concat(default_pub_key_auth_algos, mldsa_key_algos)
    if fips140::enabled() {
        default_host_key_algos = slices::delete_func(default_host_key_algos, function(algo: string) -> boolean {
            let (_, err) = hash_func(underlying_algo(algo))
            return err != nil
        })
        default_pub_key_auth_algos = slices::delete_func(default_pub_key_auth_algos, function(algo_1: string) -> boolean {
            let (_, err_1) = hash_func(underlying_algo(algo_1))
            return err_1 != nil
        })
    }
}

function hash_func(format: string) -> (crypto::Hash, Error) {
    when format is {
        KEY_ALGO_RSASHA256 | KEY_ALGO_ECDSA256 | KEY_ALGO_SKED25519 | KEY_ALGO_SKECDSA256 => {
            return (crypto::SHA256, nil)
        }
        KEY_ALGO_ECDSA384 => {
            return (crypto::SHA384, nil)
        }
        KEY_ALGO_RSASHA512 | KEY_ALGO_ECDSA521 => {
            return (crypto::SHA512, nil)
        }
        KEY_ALGO_ED25519 => {
            return (0, nil)
        }
        KEY_ALGO_MLDSA44 | KEY_ALGO_MLDSA65 | KEY_ALGO_MLDSA87 | KEY_ALGO_MLDSA44_ED25519 => {
            return (0, nil)
        }
        KEY_ALGO_RSA => {
            if fips140::enabled() {
                return (0, fmt::errorf("ssh: hash algorithm for format %q not allowed in FIPS 140 mode", format))
            }
            return (crypto::SHA1, nil)
        }
        _ => {
            return (0, fmt::errorf("ssh: hash algorithm for format %q not mapped", format))
        }
    }
}

// SupportedAlgorithms returns algorithms currently implemented by this package,
// excluding those with security issues, which are returned by
// InsecureAlgorithms. The algorithms listed here are in preference order.
export function supported_algorithms() -> Algorithms {
    return Algorithms { ciphers: slices::clone(supported_ciphers), ma_cs: slices::clone(supported_ma_cs), key_exchanges: slices::clone(supported_kex_algos), host_keys: slices::clone(supported_host_key_algos), public_key_auths: slices::clone(supported_pub_key_auth_algos) }
}

// InsecureAlgorithms returns algorithms currently implemented by this package
// and which have security issues.
export function insecure_algorithms() -> Algorithms {
    return Algorithms { key_exchanges: slices::clone(insecure_kex_algos), ciphers: slices::clone(insecure_ciphers), ma_cs: slices::clone(insecure_ma_cs), host_keys: slices::clone(insecure_host_key_algos), public_key_auths: slices::clone(insecure_pub_key_auth_algos) }
}

let supported_compressions = ([string]) { COMPRESSION_NONE }

// algorithmsForKeyFormat returns the supported signature algorithms for a given
// public key format (PublicKey.Type), in order of preference. See RFC 8332,
// Section 2. See also the note in sendKexInit on backwards compatibility.
function algorithms_for_key_format(key_format: string) -> [string] {
    when key_format is {
        KEY_ALGO_RSA => {
            return ([string]) { KEY_ALGO_RSASHA256, KEY_ALGO_RSASHA512, KEY_ALGO_RSA }
        }
        CERT_ALGO_RS_AV01 => {
            return ([string]) { CERT_ALGO_RSASHA256V01, CERT_ALGO_RSASHA512V01, CERT_ALGO_RS_AV01 }
        }
        _ => {
            return ([string]) { key_format }
        }
    }
}

// keyFormatForAlgorithm returns the key format corresponding to the given
// signature algorithm. It returns an empty string if the signature algorithm is
// invalid or unsupported.
function key_format_for_algorithm(sig_algo: string) -> string {
    when sig_algo is {
        KEY_ALGO_RSA | KEY_ALGO_RSASHA256 | KEY_ALGO_RSASHA512 => {
            return KEY_ALGO_RSA
        }
        CERT_ALGO_RS_AV01 | CERT_ALGO_RSASHA256V01 | CERT_ALGO_RSASHA512V01 => {
            return CERT_ALGO_RS_AV01
        }
        KEY_ALGO_ED25519 | KEY_ALGO_SKED25519 | KEY_ALGO_SKECDSA256 | KEY_ALGO_ECDSA256 | KEY_ALGO_ECDSA384 | KEY_ALGO_ECDSA521 | CERT_ALGO_ECDSA256V01 | CERT_ALGO_ECDSA384V01 | CERT_ALGO_ECDSA521V01 | CERT_ALGO_SKECDSA256V01 | CERT_ALGO_ED25519V01 | CERT_ALGO_SKED25519V01 => {
            return sig_algo
        }
        KEY_ALGO_MLDSA44 | KEY_ALGO_MLDSA65 | KEY_ALGO_MLDSA87 | CERT_ALGO_MLDSA44V01_GO | CERT_ALGO_MLDSA65V01_GO | CERT_ALGO_MLDSA87V01_GO | KEY_ALGO_MLDSA44_ED25519 | CERT_ALGO_MLDSA44_ED25519 => {
            if slices::contains(mldsa_key_algos, sig_algo) or slices::contains(mldsa_cert_algos, sig_algo) {
                return sig_algo
            }
            return ""
        }
        _ => {
            return ""
        }
    }
}

// isRSA returns whether algo is a supported RSA algorithm, including certificate
// algorithms.
function is_rsa(algo: string) -> boolean {
    let algos = algorithms_for_key_format(KEY_ALGO_RSA)
    return slices::contains(algos, underlying_algo(algo))
}

function is_rsa_cert(algo: string) -> boolean {
    let (_, ok) = cert_key_algo_names[algo]
    if not ok {
        return false
    }
    return is_rsa(algo)
}

// unexpectedMessageError results when the SSH message that we received didn't
// match what we wanted.
function unexpected_message_error(expected: uint8, got: uint8) -> Error {
    return fmt::errorf("ssh: unexpected message type %d (expected %d)", got, expected)
}

// parseError results from a malformed SSH message.
function parse_error(tag: uint8) -> Error {
    return fmt::errorf("ssh: parse error in message type %d", tag)
}

function find_common(what: string, client: [string], server: [string], is_client: boolean) -> (string, Error) {
    for c in client {
        for s in server {
            if c == s {
                if is_client {
                    return (c, nil)
                }
                return (s, nil)
            }
        }
    }
    let mutable err = &AlgorithmNegotiationError { what: what }
    if is_client {
        err.supported_algorithms = client
        err.requested_algorithms = server
    } else {
        err.supported_algorithms = server
        err.requested_algorithms = client
    }
    return ("", err)
}

// AlgorithmNegotiationError defines the error returned if the client and the
// server cannot agree on an algorithm for key exchange, host key, cipher, MAC.
export struct AlgorithmNegotiationError {
    export what: string `json:"What" xml:"What,xdefault"`,
    export requested_algorithms: [string] `json:"RequestedAlgorithms" xml:"RequestedAlgorithms,xdefault"`,
    export supported_algorithms: [string] `json:"SupportedAlgorithms" xml:"SupportedAlgorithms,xdefault"`,
}

export function (a: &AlgorithmNegotiationError).error() -> string {
    return fmt::sprintf("ssh: no common algorithm for %s; we offered: %q, peer offered: %q", a.what, a.supported_algorithms, a.requested_algorithms)
}

// DirectionAlgorithms defines the algorithms negotiated in one direction
// (either read or write).
export struct DirectionAlgorithms {
    export cipher: string `json:"Cipher" xml:"Cipher,xdefault"`,
    export mac: string `json:"MAC" xml:"MAC,xdefault"`,
    compression: string,
}

// rekeyBytes returns a rekeying intervals in bytes.
function (a: &DirectionAlgorithms).rekey_bytes() -> int64 {
    when a.cipher is {
        CIPHER_AES128_CTR | CIPHER_AES192_CTR | CIPHER_AES256_CTR | CIPHER_AES128_GCM | CIPHER_AES256_GCM | INSECURE_CIPHER_AES128_CBC => {
            return 16 * (1 << 32)
        }
    }
    return 1 << 30
}

let aead_ciphers = ({string: boolean}) { CIPHER_AES128_GCM: true, CIPHER_AES256_GCM: true, CIPHER_CHA_CHA20_POLY1305: true }

function find_agreed_algorithms(is_client: boolean, client_kex_init: &KexInitMsg, server_kex_init: &KexInitMsg) -> (&NegotiatedAlgorithms, Error) {
    let mutable err: Error = nil
    _ = err
    let mutable result = &NegotiatedAlgorithms {}
    (result.key_exchange, err) = find_common("key exchange", client_kex_init.kex_algos, server_kex_init.kex_algos, is_client)
    if err != nil {
        return (nil, err)
    }
    (result.host_key, err) = find_common("host key", client_kex_init.server_host_key_algos, server_kex_init.server_host_key_algos, is_client)
    if err != nil {
        return (nil, err)
    }
    let (mutable stoc, mutable ctos) = (&result.write, &result.read)
    if is_client {
        (ctos, stoc) = (stoc, ctos)
    }
    (ctos.cipher, err) = find_common("client to server cipher", client_kex_init.ciphers_client_server, server_kex_init.ciphers_client_server, is_client)
    if err != nil {
        return (nil, err)
    }
    (stoc.cipher, err) = find_common("server to client cipher", client_kex_init.ciphers_server_client, server_kex_init.ciphers_server_client, is_client)
    if err != nil {
        return (nil, err)
    }
    if not aead_ciphers[ctos.cipher] {
        (ctos.mac, err) = find_common("client to server MAC", client_kex_init.ma_cs_client_server, server_kex_init.ma_cs_client_server, is_client)
        if err != nil {
            return (nil, err)
        }
    }
    if not aead_ciphers[stoc.cipher] {
        (stoc.mac, err) = find_common("server to client MAC", client_kex_init.ma_cs_server_client, server_kex_init.ma_cs_server_client, is_client)
        if err != nil {
            return (nil, err)
        }
    }
    (ctos.compression, err) = find_common("client to server compression", client_kex_init.compression_client_server, server_kex_init.compression_client_server, is_client)
    if err != nil {
        return (nil, err)
    }
    (stoc.compression, err) = find_common("server to client compression", client_kex_init.compression_server_client, server_kex_init.compression_server_client, is_client)
    if err != nil {
        return (nil, err)
    }
    return (result, nil)
}

// If rekeythreshold is too small, we can't make any progress sending
// stuff.
const MIN_REKEY_THRESHOLD: uint64 = 256

// Config contains configuration data common to both ServerConfig and
// ClientConfig.
export struct Config {
    export rand: io::Reader `json:"Rand" xml:"Rand,xdefault"`,
    export rekey_threshold: uint64 `json:"RekeyThreshold" xml:"RekeyThreshold,xdefault"`,
    export key_exchanges: [string] `json:"KeyExchanges" xml:"KeyExchanges,xdefault"`,
    export ciphers: [string] `json:"Ciphers" xml:"Ciphers,xdefault"`,
    export ma_cs: [string] `json:"MACs" xml:"MACs,xdefault"`,
}

// SetDefaults sets sensible values for unset fields in config. This is
// exported for testing: Configs passed to SSH functions are copied and have
// default values set automatically.
export function (mutable c: &Config).set_defaults() {
    if c.rand == nil {
        c.rand = rand::reader
    }
    if c.ciphers.length() == 0 {
        c.ciphers = default_ciphers
    }
    let mutable ciphers: [string] = nil
    for c_1 in c.ciphers {
        if cipher_modes[c_1] != nil {
            ciphers = ciphers.appending(c_1)
        }
    }
    c.ciphers = ciphers
    if c.key_exchanges.length() == 0 {
        c.key_exchanges = default_kex_algos
    }
    let mutable kexs: [string] = nil
    for k in c.key_exchanges {
        if kex_algo_map[k] != nil {
            kexs = kexs.appending(k)
            if (k == KEY_EXCHANGE_CURVE25519) and not slices::contains(c.key_exchanges, KEY_EXCHANGE_CURVE25519_LIB_SSH) {
                kexs = kexs.appending(KEY_EXCHANGE_CURVE25519_LIB_SSH)
            }
        }
    }
    c.key_exchanges = kexs
    if c.ma_cs.length() == 0 {
        c.ma_cs = default_ma_cs
    }
    let mutable macs: [string] = nil
    for m in c.ma_cs {
        if mac_modes[m] != nil {
            macs = macs.appending(m)
        }
    }
    c.ma_cs = macs
    if c.rekey_threshold == 0 {
    } else if c.rekey_threshold < MIN_REKEY_THRESHOLD {
        c.rekey_threshold = MIN_REKEY_THRESHOLD
    } else if c.rekey_threshold >= math::MAX_INT64 {
        c.rekey_threshold = math::MAX_INT64
    }
}

// buildDataSignedForAuth returns the data that is signed in order to prove
// possession of a private key. See RFC 4252, section 7. algo is the advertised
// algorithm, and may be a certificate type.
function build_data_signed_for_auth(session_id: [byte], req: UserAuthRequestMsg, algo: string, pub_key: [byte]) -> [byte] {
    let data = struct { export session: [byte] `json:"Session" xml:"Session,xdefault"`, export type: byte `json:"Type" xml:"Type,xdefault"`, export user: string `json:"User" xml:"User,xdefault"`, export service: string `json:"Service" xml:"Service,xdefault"`, export method: string `json:"Method" xml:"Method,xdefault"`, export sign: boolean `json:"Sign" xml:"Sign,xdefault"`, export algo: string `json:"Algo" xml:"Algo,xdefault"`, export pub_key: [byte] `json:"PubKey" xml:"PubKey,xdefault"` } { session: session_id, type: MSG_USER_AUTH_REQUEST, user: req.user, service: req.service, method: req.method, sign: true, algo: algo, pub_key: pub_key }
    return marshal(data)
}

function append_u16(buf: [byte], n: uint16) -> [byte] {
    return buf.appending_all([((n >> 8) as byte), (n as byte)])
}

function append_u32(buf: [byte], n: uint32) -> [byte] {
    return buf.appending_all([((n >> 24) as byte), ((n >> 16) as byte), ((n >> 8) as byte), (n as byte)])
}

function append_u64(buf: [byte], n: uint64) -> [byte] {
    return buf.appending_all([((n >> 56) as byte), ((n >> 48) as byte), ((n >> 40) as byte), ((n >> 32) as byte), ((n >> 24) as byte), ((n >> 16) as byte), ((n >> 8) as byte), (n as byte)])
}

function append_int(buf: [byte], n: integer) -> [byte] {
    return append_u32(buf, (n as uint32))
}

function append_string(mutable buf: [byte], s: string) -> [byte] {
    buf = append_u32(buf, (s.length() as uint32))
    buf = buf.extend(s)
    return buf
}

function append_bool(buf: [byte], b: boolean) -> [byte] {
    if b {
        return buf.appending(1)
    }
    return buf.appending(0)
}

// newCond is a helper to hide the fact that there is no usable zero
// value for sync.Cond.
function new_cond() -> &sync::Cond {
    return sync::new_cond(&sync::Mutex {})
}

// window represents the buffer available to clients
// wishing to write to a channel.
struct Window {
    export &sync::Cond,
    win: uint32,
    write_waiters: integer,
    closed: boolean,
}

// add adds win to the amount of window available
// for consumers.
function (mutable w: &Window).add(win: uint32) -> boolean {
    if win == 0 {
        return true
    }
    w.l.lock()
    if (w.win + win) < win {
        w.l.unlock()
        return false
    }
    w.win += win
    w.broadcast()
    w.l.unlock()
    return true
}

// close sets the window to closed, so all reservations fail
// immediately.
function (mutable w: &Window).close_1() {
    w.l.lock()
    w.closed = true
    w.broadcast()
    w.l.unlock()
}

// reserve reserves win from the available window capacity.
// If no capacity remains, reserve will block. reserve may
// return less than requested.
function (mutable w: &Window).reserve(mutable win: uint32) -> (uint32, Error) {
    let mutable err: Error = nil
    w.l.lock()
    w.write_waiters += 1
    w.broadcast()
    while (w.win == 0) and not w.closed {
        w.wait()
    }
    w.write_waiters -= 1
    if w.win < win {
        win = w.win
    }
    w.win -= win
    if w.closed {
        err = io::eof
    }
    w.l.unlock()
    return (win, err)
}

// waitWriterBlocked waits until some goroutine is blocked for further
// writes. It is used in tests only.
function (w: &Window).wait_writer_blocked() {
    w.Cond.l.lock()
    while w.write_waiters == 0 {
        w.Cond.wait()
    }
    w.Cond.l.unlock()
}
