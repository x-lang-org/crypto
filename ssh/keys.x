// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import bytes
import crypto
import crypto.aes
import crypto.cipher
import crypto.dsa
import crypto.ecdsa
import crypto.ed25519
import crypto.elliptic
import crypto.md5
import crypto.rand
import crypto.rsa
import crypto.sha256
import crypto.x509
import encoding.asn1
import encoding.base64
import encoding.binary
import encoding.hex
import encoding.pem
import errors
import fmt
import io
import math.big
import slices
import strings
import "golang.org/x/crypto/ssh/internal/bcrypt_pbkdf"

// Public key algorithms names. These values can appear in PublicKey.Type,
// ClientConfig.HostKeyAlgorithms, Signature.Format, or as AlgorithmSigner
// arguments.
export const KEY_ALGO_RSA = "ssh-rsa"
// Deprecated: DSA is no longer supported.
export const KEY_ALGO_DSA = INSECURE_KEY_ALGO_DSA
// Deprecated: DSA is no longer supported.
export const INSECURE_KEY_ALGO_DSA = "ssh-dss"
export const KEY_ALGO_ECDSA256 = "ecdsa-sha2-nistp256"
export const KEY_ALGO_SKECDSA256 = "sk-ecdsa-sha2-nistp256@openssh.com"
export const KEY_ALGO_ECDSA384 = "ecdsa-sha2-nistp384"
export const KEY_ALGO_ECDSA521 = "ecdsa-sha2-nistp521"
export const KEY_ALGO_ED25519 = "ssh-ed25519"
export const KEY_ALGO_SKED25519 = "sk-ssh-ed25519@openssh.com"
// KeyAlgoMLDSA44, KeyAlgoMLDSA65 and KeyAlgoMLDSA87 are the ML-DSA
// algorithms of [SSH-MLDSA].
export const KEY_ALGO_MLDSA44 = "ssh-mldsa-44"
export const KEY_ALGO_MLDSA65 = "ssh-mldsa-65"
export const KEY_ALGO_MLDSA87 = "ssh-mldsa-87"
// KeyAlgoMLDSA44Ed25519 is the ML-DSA-44 and Ed25519 composite algorithm
// of [SSH-COMPOSITE-SIGS].
export const KEY_ALGO_MLDSA44_ED25519 = "ssh-mldsa44-ed25519"
// KeyAlgoRSASHA256 and KeyAlgoRSASHA512 are only public key algorithms, not
// public key formats, so they can't appear as a PublicKey.Type. The
// corresponding PublicKey.Type is KeyAlgoRSA. See RFC 8332, Section 2.
export const KEY_ALGO_RSASHA256 = "rsa-sha2-256"
export const KEY_ALGO_RSASHA512 = "rsa-sha2-512"

// Deprecated: use KeyAlgoRSA.
export const SIG_ALGO_RSA = KEY_ALGO_RSA
// Deprecated: use KeyAlgoRSASHA256.
export const SIG_ALGO_RSASHA2256 = KEY_ALGO_RSASHA256
// Deprecated: use KeyAlgoRSASHA512.
export const SIG_ALGO_RSASHA2512 = KEY_ALGO_RSASHA512

// parsePubKey parses a public key of the given algorithm.
// Use ParsePublicKey for keys with prepended algorithm.
function parse_pub_key(in: [byte], algo: string) -> (PublicKey, [byte], Error) {
    when algo is {
        KEY_ALGO_RSA => {
            return parse_rsa(in)
        }
        KEY_ALGO_ECDSA256 | KEY_ALGO_ECDSA384 | KEY_ALGO_ECDSA521 => {
            return parse_ecdsa(in, algo)
        }
        KEY_ALGO_SKECDSA256 => {
            return parse_skecdsa(in)
        }
        KEY_ALGO_ED25519 => {
            return parse_ed25519(in)
        }
        KEY_ALGO_SKED25519 => {
            return parse_sk_ed25519(in)
        }
        KEY_ALGO_MLDSA44 | KEY_ALGO_MLDSA65 | KEY_ALGO_MLDSA87 => {
            return parse_mldsa(in, algo)
        }
        KEY_ALGO_MLDSA44_ED25519 => {
            return parse_composite(in, algo)
        }
        CERT_ALGO_RS_AV01 | CERT_ALGO_ECDSA256V01 | CERT_ALGO_ECDSA384V01 | CERT_ALGO_ECDSA521V01 | CERT_ALGO_SKECDSA256V01 | CERT_ALGO_ED25519V01 | CERT_ALGO_SKED25519V01 | CERT_ALGO_MLDSA44V01_GO | CERT_ALGO_MLDSA65V01_GO | CERT_ALGO_MLDSA87V01_GO | CERT_ALGO_MLDSA44_ED25519 => {
            let (cert, err_1) = parse_cert(in, cert_key_algo_names[algo])
            if err_1 != nil {
                return (nil, nil, err_1)
            }
            return (cert, nil, nil)
        }
    }
    {
        let key_format = key_format_for_algorithm(algo)
        if key_format != "" {
            return (nil, nil, fmt::errorf("ssh: signature algorithm %q isn't a key format; key is malformed and should be re-encoded with type %q", algo, key_format))
        }
    }
    return (nil, nil, fmt::errorf("ssh: unknown key algorithm: %q", algo))
}

// trimSpace removes leading and trailing ASCII space and tab.
function trim_space(in: [byte]) -> [byte] {
    return bytes::trim(in, " \t")
}

// asciiFields splits in around each run of ASCII space and tab.
function ascii_fields(in: [byte]) -> [[byte]] {
    return bytes::fields_func(in, function(r: character) -> boolean {
        return (r == ' ') or (r == '\t')
    })
}

// dropCR removes a single trailing carriage return, so that an entry written
// with CRLF line endings is read like one written with LF endings. A carriage
// return anywhere else belongs to the field that holds it.
function drop_cr(in: [byte]) -> [byte] {
    return bytes::trim_suffix(in, ("\r" as [byte]))
}

// parseAuthorizedKey parses a public key in OpenSSH authorized_keys format
// (see sshd(8) manual page) once the options and key type fields have been
// removed.
function parse_authorized_key_1(mutable in: [byte]) -> (PublicKey, string, Error) {
    let mutable out: PublicKey = nil
    _ = out
    let mutable comment: string = ""
    _ = comment
    let mutable err: Error = nil
    _ = err
    in = trim_space(in)
    let mutable i = bytes::index_any(in, " \t")
    if i == -1 {
        i = in.length()
    }
    let base64_key = in[..<i]
    let mutable key = ([byte])::with_length(base64::std_encoding.decoded_len(base64_key.length()))
    let (n, _tmp) = base64::std_encoding.decode(key, base64_key)
    err = _tmp
    if err != nil {
        return (nil, "", err)
    }
    key = key[..<n]
    (out, err) = parse_public_key(key)
    if err != nil {
        return (nil, "", err)
    }
    comment = (trim_space(in[i..]) as string)
    return (out, comment, nil)
}

// ParseKnownHosts parses an entry in the format of the known_hosts file.
//
// The known_hosts format is documented in the sshd(8) manual page. This
// function will parse a single entry from in. On successful return, marker
// will contain the optional marker value (i.e. "cert-authority" or "revoked")
// or else be empty, hosts will contain the hosts that this entry matches,
// pubKey will contain the public key and comment will contain any trailing
// comment at the end of the line. See the sshd(8) manual page for the various
// forms that a host string can take.
//
// The unparsed remainder of the input will be returned in rest. This function
// can be called repeatedly to parse multiple entries.
//
// If no entries were found in the input then err will be io.EOF. Otherwise a
// non-nil err value indicates a parse error, and rest contains the input
// following the invalid entry.
export function parse_known_hosts(mutable in: [byte]) -> (string, [string], PublicKey, string, [byte], Error) {
    let mutable pub_key: PublicKey = nil
    _ = pub_key
    let mutable comment: string = ""
    _ = comment
    let mutable rest: [byte] = nil
    _ = rest
    let mutable err: Error = nil
    _ = err
    while in.length() > 0 {
        let end = bytes::index_byte(in, '\n')
        if end != -1 {
            rest = in[end + 1..]
            in = in[..<end]
        } else {
            rest = nil
        }
        in = drop_cr(in)
        in = trim_space(in)
        if (in.length() == 0) or (in[0] == '#') {
            in = rest
            continue
        }
        let i = bytes::index_any(in, " \t")
        if i == -1 {
            in = rest
            continue
        }
        let mutable key_fields = ascii_fields(in)
        if key_fields.length() < 3 {
            return ("", nil, nil, "", rest, errors::new("ssh: invalid entry in known_hosts data"))
        }
        let mutable marker_1 = ""
        if key_fields[0][0] == '@' {
            marker_1 = (key_fields[0][1..] as string)
            key_fields = key_fields[1..]
        }
        let hosts_1 = (key_fields[0] as string)
        let want_type = (key_fields[1] as string)
        let key = bytes::join(key_fields[2..], (" " as [byte]))
        {
            (pub_key, comment, err) = parse_authorized_key_1(key)
            if err != nil {
                return ("", nil, nil, "", rest, err)
            }
        }
        if pub_key.type() != want_type {
            return ("", nil, nil, "", rest, fmt::errorf("ssh: known hosts key type mismatch: human-readable type %q, encoded type %q", want_type, pub_key.type()))
        }
        return (marker_1, strings::split(hosts_1, ","), pub_key, comment, rest, nil)
    }
    return ("", nil, nil, "", nil, io::eof)
}

// ParseAuthorizedKey parses a public key from an authorized_keys file used in
// OpenSSH according to the sshd(8) manual page. Invalid lines are ignored.
export function parse_authorized_key(mutable in: [byte]) -> (PublicKey, string, [string], [byte], Error) {
    let mutable out: PublicKey = nil
    _ = out
    let mutable comment: string = ""
    _ = comment
    let mutable options: [string] = nil
    _ = options
    let mutable rest: [byte] = nil
    _ = rest
    let mutable err: Error = nil
    _ = err
    let mutable last_err: Error = nil
    while in.length() > 0 {
        let end = bytes::index_byte(in, '\n')
        if end != -1 {
            rest = in[end + 1..]
            in = in[..<end]
        } else {
            rest = nil
        }
        in = drop_cr(in)
        in = trim_space(in)
        if (in.length() == 0) or (in[0] == '#') {
            in = rest
            continue
        }
        let mutable i = bytes::index_any(in, " \t")
        if i == -1 {
            in = rest
            continue
        }
        {
            (out, comment, err) = parse_authorized_key_1(in[i..])
            if err == nil {
                if (in[..<i] as string) == out.type() {
                    return (out, comment, options, rest, nil)
                }
                err = fmt::errorf("ssh: authorized keys key type mismatch: human-readable type %q, encoded type %q", in[..<i], out.type())
            }
        }
        last_err = err
        if errors::is(err, errors::err_unsupported) {
            in = rest
            continue
        }
        let mutable b: byte = 0
        let mutable in_quote = false
        let mutable candidate_options: [string] = nil
        let mutable option_start = 0
        for (i_1, b_1) in in {
            (i, b) = (i_1, b_1)
            let is_end = not in_quote and ((b == ' ') or (b == '\t'))
            if ((b == ',') and not in_quote) or is_end {
                if (i - option_start) > 0 {
                    candidate_options = candidate_options.appending((in[option_start..<i] as string))
                }
                option_start = i + 1
            }
            if is_end {
                break
            }
            if (b == '"') and ((i == 0) or ((i > 0) and (in[i - 1] != '\\'))) {
                in_quote = not in_quote
            }
        }
        while (i < in.length()) and ((in[i] == ' ') or (in[i] == '\t')) {
            i += 1
        }
        if i == in.length() {
            in = rest
            continue
        }
        in = in[i..]
        i = bytes::index_any(in, " \t")
        if i == -1 {
            in = rest
            continue
        }
        {
            (out, comment, err) = parse_authorized_key_1(in[i..])
            if err == nil {
                if (in[..<i] as string) == out.type() {
                    options = candidate_options
                    return (out, comment, options, rest, nil)
                }
                err = fmt::errorf("ssh: authorized keys key type mismatch: human-readable type %q, encoded type %q", in[..<i], out.type())
            }
        }
        last_err = err
        in = rest
        continue
    }
    if last_err != nil {
        return (nil, "", nil, nil, fmt::errorf("ssh: no key found; last parsing error for ignored line: %w", last_err))
    }
    return (nil, "", nil, nil, errors::new("ssh: no key found"))
}

// ParsePublicKey parses an SSH public key or certificate formatted for use in
// the SSH wire protocol according to RFC 4253, section 6.6.
export function parse_public_key(mutable in: [byte]) -> (PublicKey, Error) {
    let mutable out: PublicKey = nil
    _ = out
    let mutable err: Error = nil
    _ = err
    let (algo, _tmp, ok) = parse_string(in)
    in = _tmp
    if not ok {
        return (nil, err_short_read)
    }
    let mutable rest: [byte] = nil
    (out, rest, err) = parse_pub_key(in, (algo as string))
    if rest.length() > 0 {
        return (nil, errors::new("ssh: trailing junk in public key"))
    }
    return (out, err)
}

// MarshalAuthorizedKey serializes key for inclusion in an OpenSSH
// authorized_keys file. The return value ends with newline.
export function marshal_authorized_key(key: PublicKey) -> [byte] {
    let b = &bytes::Buffer {}
    b.write_string(key.type())
    b.write_byte(' ')
    let e = base64::new_encoder(base64::std_encoding, b)
    e.write(key.marshal())
    e.close()
    b.write_byte('\n')
    return b.bytes()
}

// MarshalPrivateKey returns a PEM block with the private key serialized in the
// OpenSSH format. [*CompositePrivateKey] keys are supported,
// [*crypto/mldsa.PrivateKey] keys are not, since no OpenSSH format is defined
// for them: use [x509.MarshalPKCS8PrivateKey] instead.
export function marshal_private_key(key: crypto::PrivateKey, comment: string) -> (&pem::Block, Error) {
    return marshal_open_ssh_private_key(key, comment, unencrypted_open_ssh_marshaler)
}

// MarshalPrivateKeyWithPassphrase returns a PEM block holding the encrypted
// private key serialized in the OpenSSH format.
export function marshal_private_key_with_passphrase(key: crypto::PrivateKey, comment: string, passphrase: [byte]) -> (&pem::Block, Error) {
    return marshal_open_ssh_private_key(key, comment, passphrase_protected_open_ssh_marshaler(passphrase))
}

// PublicKey represents a public key using an unspecified algorithm.
//
// Some PublicKeys provided by this package also implement CryptoPublicKey.
export interface PublicKey {
    function type() -> string
    function marshal() -> [byte]
    function verify(data: [byte], sig: &Signature) -> Error
}

// CryptoPublicKey, if implemented by a PublicKey,
// returns the underlying crypto.PublicKey form of the key.
export interface CryptoPublicKey {
    function crypto_public_key() -> crypto::PublicKey
}

// A Signer can create signatures that verify against a public key.
//
// Some Signers provided by this package also implement MultiAlgorithmSigner.
export interface Signer {
    function public_key() -> PublicKey
    function sign(rand: io::Reader, data: [byte]) -> (&Signature, Error)
}

// An AlgorithmSigner is a Signer that also supports specifying an algorithm to
// use for signing.
//
// An AlgorithmSigner can't advertise the algorithms it supports, unless it also
// implements MultiAlgorithmSigner, so it should be prepared to be invoked with
// every algorithm supported by the public key format.
export interface AlgorithmSigner extends Signer {
    function sign_with_algorithm(rand: io::Reader, data: [byte], algorithm: string) -> (&Signature, Error)
}

// MultiAlgorithmSigner is an AlgorithmSigner that also reports the algorithms
// supported by that signer.
export interface MultiAlgorithmSigner extends AlgorithmSigner {
    function algorithms() -> [string]
}

// NewSignerWithAlgorithms returns a signer restricted to the specified
// algorithms. The algorithms must be set in preference order. The list must not
// be empty, and it must not include certificate types. An error is returned if
// the specified algorithms are incompatible with the public key type.
export function new_signer_with_algorithms(signer: AlgorithmSigner, algorithms: [string]) -> (MultiAlgorithmSigner, Error) {
    if algorithms.length() == 0 {
        return (nil, errors::new("ssh: please specify at least one valid signing algorithm"))
    }
    let mutable signer_algos: [string] = nil
    let supported_algos = algorithms_for_key_format(underlying_algo(signer.public_key().type()))
    {
        let (s, ok) = try_as<&MultiAlgorithmSigner_1>(signer)
        if ok {
            signer_algos = s.algorithms()
        } else {
            signer_algos = supported_algos
        }
    }
    for algo in algorithms {
        if not slices::contains(supported_algos, algo) {
            return (nil, fmt::errorf("ssh: algorithm %q is not supported for key type %q", algo, signer.public_key().type()))
        }
        if not slices::contains(signer_algos, algo) {
            return (nil, fmt::errorf("ssh: algorithm %q is restricted for the provided signer", algo))
        }
    }
    return (&MultiAlgorithmSigner_1 { AlgorithmSigner: signer, supported_algorithms: algorithms }, nil)
}

struct MultiAlgorithmSigner_1 {
    export AlgorithmSigner,
    supported_algorithms: [string],
}

export function (s: &MultiAlgorithmSigner_1).algorithms() -> [string] {
    return s.supported_algorithms
}

function (s: &MultiAlgorithmSigner_1).is_algorithm_supported(mutable algorithm: string) -> boolean {
    if algorithm == "" {
        algorithm = underlying_algo(s.public_key().type())
    }
    for algo in s.supported_algorithms {
        if algorithm == algo {
            return true
        }
    }
    return false
}

export function (s: &MultiAlgorithmSigner_1).sign_with_algorithm(rand_1: io::Reader, data: [byte], algorithm: string) -> (&Signature, Error) {
    if not s.is_algorithm_supported(algorithm) {
        return (nil, fmt::errorf("ssh: algorithm %q is not supported: %v", algorithm, s.supported_algorithms))
    }
    return s.AlgorithmSigner.sign_with_algorithm(rand_1, data, algorithm)
}

type RsaPublicKey = rsa::PublicKey

export function (r: &RsaPublicKey).type() -> string {
    return "ssh-rsa"
}

// parseRSA parses an RSA key according to RFC 4253, section 6.6.
function parse_rsa(in: [byte]) -> (PublicKey, [byte], Error) {
    let w: struct { export e: &big::Int `json:"E" xml:"E,xdefault"`, export n: &big::Int `json:"N" xml:"N,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } = struct { export e: &big::Int `json:"E" xml:"E,xdefault"`, export n: &big::Int `json:"N" xml:"N,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } {}
    {
        let err_1 = unmarshal(in, &w)
        if err_1 != nil {
            return (nil, nil, err_1)
        }
    }
    if w.n.bit_len() > 16384 {
        return (nil, nil, errors::new("ssh: rsa modulus too large"))
    }
    if w.e.bit_len() > 24 {
        return (nil, nil, errors::new("ssh: exponent too large"))
    }
    let e = w.e.int64()
    if (e < 3) or ((e & 1) == 0) {
        return (nil, nil, errors::new("ssh: incorrect exponent"))
    }
    let mutable key: rsa::PublicKey = rsa::PublicKey {}
    key.e = (e as integer)
    key.n = w.n
    return (((&key) as (&RsaPublicKey)), w.rest, nil)
}

export function (r: &RsaPublicKey).marshal() -> [byte] {
    let e = (&big::Int {}).set_int64((r.e as int64))
    let wirekey = struct { export name: string `json:"Name" xml:"Name,xdefault"`, export e: &big::Int `json:"E" xml:"E,xdefault"`, export n: &big::Int `json:"N" xml:"N,xdefault"` } { name: KEY_ALGO_RSA, e: e, n: r.n }
    return marshal(&wirekey)
}

export function (r: &RsaPublicKey).verify(data: [byte], sig: &Signature) -> Error {
    let supported_algos = algorithms_for_key_format(r.type())
    if not slices::contains(supported_algos, sig.format) {
        return fmt::errorf("ssh: signature type %q for key type %q", sig.format, r.type())
    }
    let (hash, err) = hash_func(sig.format)
    if err != nil {
        return err
    }
    let h = hash.new()
    h.write(data)
    let digest = h.sum(nil)
    let mutable blob = sig.blob
    let key_size = (r as (&rsa::PublicKey)).size()
    if blob.length() < key_size {
        let padded = ([byte])::with_length(key_size)
        padded[key_size - blob.length()..].copy_from(blob)
        blob = padded
    }
    return rsa::verify_pkcs1v15((r as (&rsa::PublicKey)), hash, digest, blob)
}

export function (r: &RsaPublicKey).crypto_public_key() -> crypto::PublicKey {
    return (r as (&rsa::PublicKey))
}

type EcdsaPublicKey = ecdsa::PublicKey

export function (k: &EcdsaPublicKey).type() -> string {
    return "ecdsa-sha2-" + k.nist_id()
}

function (k: &EcdsaPublicKey).nist_id() -> string {
    when k.curve.params().bit_size is {
        256 => {
            return "nistp256"
        }
        384 => {
            return "nistp384"
        }
        521 => {
            return "nistp521"
        }
    }
    panic("ssh: unsupported ecdsa key size")
}

type Ed25519PublicKey = ed25519::PublicKey

export function (k: Ed25519PublicKey).type() -> string {
    return KEY_ALGO_ED25519
}

function parse_ed25519(in: [byte]) -> (PublicKey, [byte], Error) {
    let w: struct { export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } = struct { export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } {}
    {
        let err_1 = unmarshal(in, &w)
        if err_1 != nil {
            return (nil, nil, err_1)
        }
    }
    {
        let l = w.key_bytes.length()
        if l != ed25519::PUBLIC_KEY_SIZE {
            return (nil, nil, fmt::errorf("invalid size %d for Ed25519 public key", l))
        }
    }
    return ((w.key_bytes as Ed25519PublicKey), w.rest, nil)
}

export function (k: Ed25519PublicKey).marshal() -> [byte] {
    let w = struct { export name: string `json:"Name" xml:"Name,xdefault"`, export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"` } { name: KEY_ALGO_ED25519, key_bytes: (k as [byte]) }
    return marshal(&w)
}

export function (k: Ed25519PublicKey).verify(b: [byte], sig: &Signature) -> Error {
    if sig.format != k.type() {
        return fmt::errorf("ssh: signature type %q for key type %q", sig.format, k.type())
    }
    {
        let l = k.length()
        if l != ed25519::PUBLIC_KEY_SIZE {
            return fmt::errorf("ssh: invalid size %d for Ed25519 public key", l)
        }
    }
    {
        let ok = ed25519::verify((k as ed25519::PublicKey), b, sig.blob)
        if not ok {
            return errors::new("ssh: signature did not verify")
        }
    }
    return nil
}

export function (k: Ed25519PublicKey).crypto_public_key() -> crypto::PublicKey {
    return (k as ed25519::PublicKey)
}

function supported_elliptic_curve(curve: elliptic::Curve) -> boolean {
    return (curve == elliptic::p256()) or (curve == elliptic::p384()) or (curve == elliptic::p521())
}

// parseECDSA parses an ECDSA key according to RFC 5656, section 3.1.
function parse_ecdsa(in: [byte], expected_type: string) -> (PublicKey, [byte], Error) {
    let w: struct { export curve: string `json:"Curve" xml:"Curve,xdefault"`, export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } = struct { export curve: string `json:"Curve" xml:"Curve,xdefault"`, export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } {}
    {
        let err_1 = unmarshal(in, &w)
        if err_1 != nil {
            return (nil, nil, err_1)
        }
    }
    let actual_type = "ecdsa-sha2-" + w.curve
    if expected_type != actual_type {
        return (nil, nil, fmt::errorf("ssh: algorithm type mismatch: expected %q, found curve %q (type %q)", expected_type, w.curve, actual_type))
    }
    let mutable key = &ecdsa::PublicKey {}
    when w.curve is {
        "nistp256" => {
            key.curve = elliptic::p256()
        }
        "nistp384" => {
            key.curve = elliptic::p384()
        }
        "nistp521" => {
            key.curve = elliptic::p521()
        }
        _ => {
            return (nil, nil, errors::new("ssh: unsupported curve"))
        }
    }
    (key.x, key.y) = elliptic::unmarshal(key.curve, w.key_bytes)
    if (key.x == nil) or (key.y == nil) {
        return (nil, nil, errors::new("ssh: invalid curve point"))
    }
    return ((key as (&EcdsaPublicKey)), w.rest, nil)
}

export function (k: &EcdsaPublicKey).marshal() -> [byte] {
    let key_bytes = elliptic::marshal(k.curve, k.x, k.y)
    let w = struct { export name: string `json:"Name" xml:"Name,xdefault"`, export id: string `json:"ID" xml:"ID,xdefault"`, export key: [byte] `json:"Key" xml:"Key,xdefault"` } { name: k.type(), id: k.nist_id(), key: key_bytes }
    return marshal(&w)
}

export function (k: &EcdsaPublicKey).verify(data: [byte], sig: &Signature) -> Error {
    if sig.format != k.type() {
        return fmt::errorf("ssh: signature type %q for key type %q", sig.format, k.type())
    }
    let (hash, err) = hash_func(sig.format)
    if err != nil {
        return err
    }
    let h = hash.new()
    h.write(data)
    let digest = h.sum(nil)
    let ec_sig: struct { export r: &big::Int `json:"R" xml:"R,xdefault"`, export s: &big::Int `json:"S" xml:"S,xdefault"` } = struct { export r: &big::Int `json:"R" xml:"R,xdefault"`, export s: &big::Int `json:"S" xml:"S,xdefault"` } {}
    {
        let err_1 = unmarshal(sig.blob, &ec_sig)
        if err_1 != nil {
            return err_1
        }
    }
    if ecdsa::verify((k as (&ecdsa::PublicKey)), digest, ec_sig.r, ec_sig.s) {
        return nil
    }
    return errors::new("ssh: signature did not verify")
}

export function (k: &EcdsaPublicKey).crypto_public_key() -> crypto::PublicKey {
    return (k as (&ecdsa::PublicKey))
}

// skFields holds the additional fields present in U2F/FIDO2 signatures.
// See openssh/PROTOCOL.u2f 'SSH U2F Signatures' for details.
struct SkFields {
    export flags: byte `json:"Flags" xml:"Flags,xdefault"`,
    export counter: uint32 `json:"Counter" xml:"Counter,xdefault"`,
}

// flagUserPresence is the "user present" bit (UP) in the SK signature
// flags, matching the FIDO CTAP2 authenticatorData UP flag. See
// openssh/PROTOCOL.u2f.
const FLAG_USER_PRESENCE = 0x01

// errSKMissingUserPresence is returned by SK key Verify methods when
// the signature does not assert user presence and the key was not
// marked as no-touch-required.
let err_sk_missing_user_presence = errors::new("ssh: signature missing required user presence flag")

struct SkECDSAPublicKey {
    application: string,
    export ecdsa::PublicKey,
    no_touch_required: boolean,
}

export function (k: &SkECDSAPublicKey).type() -> string {
    return KEY_ALGO_SKECDSA256
}

function (k: &SkECDSAPublicKey).nist_id() -> string {
    return "nistp256"
}

function parse_skecdsa(in: [byte]) -> (PublicKey, [byte], Error) {
    let w: struct { export curve: string `json:"Curve" xml:"Curve,xdefault"`, export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"`, export application: string `json:"Application" xml:"Application,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } = struct { export curve: string `json:"Curve" xml:"Curve,xdefault"`, export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"`, export application: string `json:"Application" xml:"Application,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } {}
    {
        let err_1 = unmarshal(in, &w)
        if err_1 != nil {
            return (nil, nil, err_1)
        }
    }
    let mutable key = &SkECDSAPublicKey {}
    key.application = w.application
    if w.curve != "nistp256" {
        return (nil, nil, errors::new("ssh: unsupported curve"))
    }
    key.curve = elliptic::p256()
    (key.x, key.y) = elliptic::unmarshal(key.curve, w.key_bytes)
    if (key.x == nil) or (key.y == nil) {
        return (nil, nil, errors::new("ssh: invalid curve point"))
    }
    return (key, w.rest, nil)
}

export function (k: &SkECDSAPublicKey).marshal() -> [byte] {
    let key_bytes = elliptic::marshal(k.curve, k.x, k.y)
    let w = struct { export name: string `json:"Name" xml:"Name,xdefault"`, export id: string `json:"ID" xml:"ID,xdefault"`, export key: [byte] `json:"Key" xml:"Key,xdefault"`, export application: string `json:"Application" xml:"Application,xdefault"` } { name: k.type(), id: k.nist_id(), key: key_bytes, application: k.application }
    return marshal(&w)
}

export function (k: &SkECDSAPublicKey).verify(data: [byte], sig: &Signature) -> Error {
    if sig.format != k.type() {
        return fmt::errorf("ssh: signature type %q for key type %q", sig.format, k.type())
    }
    let (hash, err) = hash_func(sig.format)
    if err != nil {
        return err
    }
    let h = hash.new()
    h.write((k.application as [byte]))
    let app_digest = h.sum(nil)
    h.reset()
    h.write(data)
    let data_digest = h.sum(nil)
    let ec_sig: struct { export r: &big::Int `json:"R" xml:"R,xdefault"`, export s: &big::Int `json:"S" xml:"S,xdefault"` } = struct { export r: &big::Int `json:"R" xml:"R,xdefault"`, export s: &big::Int `json:"S" xml:"S,xdefault"` } {}
    {
        let err_1 = unmarshal(sig.blob, &ec_sig)
        if err_1 != nil {
            return err_1
        }
    }
    let skf: SkFields = SkFields {}
    {
        let err_2 = unmarshal(sig.rest, &skf)
        if err_2 != nil {
            return err_2
        }
    }
    if ((skf.flags & FLAG_USER_PRESENCE) == 0) and not k.no_touch_required {
        return err_sk_missing_user_presence
    }
    let blob = struct { export application_digest: [byte] `ssh:"rest" json:"ApplicationDigest" xml:"ApplicationDigest,xdefault"`, export flags: byte `json:"Flags" xml:"Flags,xdefault"`, export counter: uint32 `json:"Counter" xml:"Counter,xdefault"`, export message_digest: [byte] `ssh:"rest" json:"MessageDigest" xml:"MessageDigest,xdefault"` } { application_digest: app_digest, flags: skf.flags, counter: skf.counter, message_digest: data_digest }
    let original = marshal(blob)
    h.reset()
    h.write(original)
    let digest = h.sum(nil)
    if ecdsa::verify(((&k.PublicKey) as (&ecdsa::PublicKey)), digest, ec_sig.r, ec_sig.s) {
        return nil
    }
    return errors::new("ssh: signature did not verify")
}

export function (k: &SkECDSAPublicKey).crypto_public_key() -> crypto::PublicKey {
    return &k.PublicKey
}

struct SkEd25519PublicKey {
    application: string,
    export ed25519::PublicKey,
    no_touch_required: boolean,
}

export function (k: &SkEd25519PublicKey).type() -> string {
    return KEY_ALGO_SKED25519
}

function parse_sk_ed25519(in: [byte]) -> (PublicKey, [byte], Error) {
    let w: struct { export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"`, export application: string `json:"Application" xml:"Application,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } = struct { export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"`, export application: string `json:"Application" xml:"Application,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } {}
    {
        let err_1 = unmarshal(in, &w)
        if err_1 != nil {
            return (nil, nil, err_1)
        }
    }
    {
        let l = w.key_bytes.length()
        if l != ed25519::PUBLIC_KEY_SIZE {
            return (nil, nil, fmt::errorf("invalid size %d for Ed25519 public key", l))
        }
    }
    let mutable key = &SkEd25519PublicKey {}
    key.application = w.application
    key.PublicKey = (w.key_bytes as ed25519::PublicKey)
    return (key, w.rest, nil)
}

export function (k: &SkEd25519PublicKey).marshal() -> [byte] {
    let w = struct { export name: string `json:"Name" xml:"Name,xdefault"`, export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"`, export application: string `json:"Application" xml:"Application,xdefault"` } { name: KEY_ALGO_SKED25519, key_bytes: (k.PublicKey as [byte]), application: k.application }
    return marshal(&w)
}

export function (k: &SkEd25519PublicKey).verify(data: [byte], sig: &Signature) -> Error {
    if sig.format != k.type() {
        return fmt::errorf("ssh: signature type %q for key type %q", sig.format, k.type())
    }
    {
        let l = k.PublicKey.length()
        if l != ed25519::PUBLIC_KEY_SIZE {
            return fmt::errorf("invalid size %d for Ed25519 public key", l)
        }
    }
    let (hash, err) = hash_func(sig.format)
    if err != nil {
        return err
    }
    let h = hash.new()
    h.write((k.application as [byte]))
    let app_digest = h.sum(nil)
    h.reset()
    h.write(data)
    let data_digest = h.sum(nil)
    let ed_sig: struct { export signature: [byte] `ssh:"rest" json:"Signature" xml:"Signature,xdefault"` } = struct { export signature: [byte] `ssh:"rest" json:"Signature" xml:"Signature,xdefault"` } {}
    {
        let err_1 = unmarshal(sig.blob, &ed_sig)
        if err_1 != nil {
            return err_1
        }
    }
    let skf: SkFields = SkFields {}
    {
        let err_2 = unmarshal(sig.rest, &skf)
        if err_2 != nil {
            return err_2
        }
    }
    if ((skf.flags & FLAG_USER_PRESENCE) == 0) and not k.no_touch_required {
        return err_sk_missing_user_presence
    }
    let blob = struct { export application_digest: [byte] `ssh:"rest" json:"ApplicationDigest" xml:"ApplicationDigest,xdefault"`, export flags: byte `json:"Flags" xml:"Flags,xdefault"`, export counter: uint32 `json:"Counter" xml:"Counter,xdefault"`, export message_digest: [byte] `ssh:"rest" json:"MessageDigest" xml:"MessageDigest,xdefault"` } { application_digest: app_digest, flags: skf.flags, counter: skf.counter, message_digest: data_digest }
    let original = marshal(blob)
    {
        let ok = ed25519::verify(k.PublicKey, original, ed_sig.signature)
        if not ok {
            return errors::new("ssh: signature did not verify")
        }
    }
    return nil
}

export function (k: &SkEd25519PublicKey).crypto_public_key() -> crypto::PublicKey {
    return k.PublicKey
}

// NewSignerFromKey takes an [*rsa.PrivateKey], [*ecdsa.PrivateKey],
// [*crypto/mldsa.PrivateKey], [*CompositePrivateKey], or any other
// [crypto.Signer] and returns a corresponding [Signer] instance. ECDSA keys
// must use P-256, P-384 or P-521.
export function new_signer_from_key(key: any) -> (Signer, Error) {
    when key is {
        crypto::Signer as key_1 => {
            return new_signer_from_signer(key_1)
        }
        _ => {
            let key_1 = key
            return (nil, fmt::errorf("ssh: unsupported key type %T", key_1))
        }
    }
}

struct WrappedSigner {
    signer: crypto::Signer,
    pub_key: PublicKey,
}

// NewSignerFromSigner takes any crypto.Signer implementation and
// returns a corresponding Signer interface. This can be used, for
// example, with keys kept in hardware modules.
export function new_signer_from_signer(signer: crypto::Signer) -> (Signer, Error) {
    let (pub_key, err) = new_public_key(signer.public())
    if err != nil {
        return (nil, err)
    }
    return (&WrappedSigner { signer: signer, pub_key: pub_key }, nil)
}

export function (s: &WrappedSigner).public_key() -> PublicKey {
    return s.pub_key
}

export function (s: &WrappedSigner).sign(rand_1: io::Reader, data: [byte]) -> (&Signature, Error) {
    return s.sign_with_algorithm(rand_1, data, s.pub_key.type())
}

export function (s: &WrappedSigner).algorithms() -> [string] {
    return algorithms_for_key_format(s.pub_key.type())
}

export function (s: &WrappedSigner).sign_with_algorithm(rand_1: io::Reader, data: [byte], mutable algorithm: string) -> (&Signature, Error) {
    if algorithm == "" {
        algorithm = s.pub_key.type()
    }
    if not slices::contains(s.algorithms(), algorithm) {
        return (nil, fmt::errorf("ssh: unsupported signature algorithm %q for key format %q", algorithm, s.pub_key.type()))
    }
    let (hash_func_1, mutable err) = hash_func(algorithm)
    if err != nil {
        return (nil, err)
    }
    let mutable digest: [byte] = nil
    if hash_func_1 != 0 {
        let h = hash_func_1.new()
        h.write(data)
        digest = h.sum(nil)
    } else {
        digest = data
    }
    let (mutable signature, _tmp) = s.signer.sign(rand_1, digest, hash_func_1)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    {
        let (_, ok) = try_as<&EcdsaPublicKey>(s.pub_key)
        if ok {
            struct Asn1Signature {
                export r: &big::Int `json:"R" xml:"R,xdefault"`,
                export s: &big::Int `json:"S" xml:"S,xdefault"`,
            }
            let asn1_sig = &Asn1Signature {}
            let (_, mutable err_1) = asn1::unmarshal(signature, asn1_sig)
            if err_1 != nil {
                return (nil, err_1)
            }
            signature = marshal(asn1_sig)
        }
    }
    return (&Signature { format: algorithm, blob: signature }, nil)
}

// NewPublicKey takes an [*rsa.PublicKey], [*ecdsa.PublicKey],
// [ed25519.PublicKey], [*crypto/mldsa.PublicKey], or a [*CompositePublicKey],
// and returns a corresponding [PublicKey] instance. ECDSA keys must use P-256,
// P-384 or P-521.
export function new_public_key(key: any) -> (PublicKey, Error) {
    when key is {
        &rsa::PublicKey as key_1 => {
            return ((key_1 as (&RsaPublicKey)), nil)
        }
        &ecdsa::PublicKey as key_1 => {
            if not supported_elliptic_curve(key_1.curve) {
                return (nil, errors::new("ssh: only P-256, P-384 and P-521 EC keys are supported"))
            }
            return ((key_1 as (&EcdsaPublicKey)), nil)
        }
        ed25519::PublicKey as key_1 => {
            {
                let l = key_1.length()
                if l != ed25519::PUBLIC_KEY_SIZE {
                    return (nil, fmt::errorf("ssh: invalid size %d for Ed25519 public key", l))
                }
            }
            return ((key_1 as Ed25519PublicKey), nil)
        }
        &CompositePublicKey as key_1 => {
            return new_ssh_composite_public_key(key_1)
        }
        _ => {
            let key_1 = key
            let (pub, err) = new_mldsa_public_key(key_1)
            if errors::is(err, err_not_mldsa_key) {
                return (nil, fmt::errorf("ssh: unsupported key type %T", key_1))
            } else if err != nil {
                return (nil, err)
            }
            return (pub, nil)
        }
    }
}

// ParsePrivateKey returns a Signer from a PEM encoded private key. It supports
// the same keys as ParseRawPrivateKey. If the private key is encrypted, it
// will return a PassphraseMissingError.
export function parse_private_key(pem_bytes: [byte]) -> (Signer, Error) {
    let (key, err) = parse_raw_private_key(pem_bytes)
    if err != nil {
        return (nil, err)
    }
    return new_signer_from_key(key)
}

// ParsePrivateKeyWithPassphrase returns a Signer from a PEM encoded private
// key and passphrase. It supports the same keys as
// ParseRawPrivateKeyWithPassphrase.
export function parse_private_key_with_passphrase(pem_bytes: [byte], passphrase: [byte]) -> (Signer, Error) {
    let (key, err) = parse_raw_private_key_with_passphrase(pem_bytes, passphrase)
    if err != nil {
        return (nil, err)
    }
    return new_signer_from_key(key)
}

// encryptedBlock tells whether a private key is
// encrypted by examining its Proc-Type header
// for a mention of ENCRYPTED
// according to RFC 1421 Section 4.6.1.1.
function encrypted_block(block: &pem::Block) -> boolean {
    return strings::contains(block.headers["Proc-Type"], "ENCRYPTED")
}

// A PassphraseMissingError indicates that parsing this private key requires a
// passphrase. Use ParsePrivateKeyWithPassphrase.
export struct PassphraseMissingError {
    export public_key: PublicKey `json:"PublicKey" xml:"PublicKey,xdefault"`,
}

export function (self_recv: &PassphraseMissingError).error() -> string {
    return "ssh: this private key is passphrase protected"
}

// ParseRawPrivateKey returns a private key from a PEM encoded private key. It supports
// RSA, ECDSA, and Ed25519 private keys in PKCS#1, PKCS#8, OpenSSL, and OpenSSH
// formats, and composite private keys in OpenSSH format, returned as
// [*CompositePrivateKey]. If the private key is encrypted, it will return a
// [PassphraseMissingError].
export function parse_raw_private_key(pem_bytes: [byte]) -> (any, Error) {
    let (block, _) = pem::decode(pem_bytes)
    if block == nil {
        return (nil, errors::new("ssh: no key found"))
    }
    if encrypted_block(block) {
        return (nil, &PassphraseMissingError {})
    }
    when block.type is {
        "RSA PRIVATE KEY" => {
            return x509::parse_pkcs1_private_key(block.bytes)
        }
        "PRIVATE KEY" => {
            return x509::parse_pkcs8_private_key(block.bytes)
        }
        "EC PRIVATE KEY" => {
            return x509::parse_ec_private_key(block.bytes)
        }
        "OPENSSH PRIVATE KEY" => {
            return parse_open_ssh_private_key(block.bytes, unencrypted_open_ssh_key)
        }
        _ => {
            return (nil, fmt::errorf("ssh: unsupported key type %q", block.type))
        }
    }
}

// ParseRawPrivateKeyWithPassphrase returns a private key decrypted with
// passphrase from a PEM encoded private key. If the passphrase is wrong, it
// will return x509.IncorrectPasswordError.
export function parse_raw_private_key_with_passphrase(pem_bytes: [byte], passphrase: [byte]) -> (any, Error) {
    let (block, _) = pem::decode(pem_bytes)
    if block == nil {
        return (nil, errors::new("ssh: no key found"))
    }
    if block.type == "OPENSSH PRIVATE KEY" {
        return parse_open_ssh_private_key(block.bytes, passphrase_protected_open_ssh_key(passphrase))
    }
    if not encrypted_block(block) or not x509::is_encrypted_pem_block(block) {
        return (nil, errors::new("ssh: not an encrypted key"))
    }
    let (buf, mutable err) = x509::decrypt_pem_block(block, passphrase)
    if err != nil {
        if err == x509::incorrect_password_error {
            return (nil, err)
        }
        return (nil, fmt::errorf("ssh: cannot decode encrypted private keys: %v", err))
    }
    let mutable result: any = nil
    when block.type is {
        "RSA PRIVATE KEY" => {
            (result, err) = x509::parse_pkcs1_private_key(buf)
        }
        "EC PRIVATE KEY" => {
            (result, err) = x509::parse_ec_private_key(buf)
        }
        _ => {
            err = fmt::errorf("ssh: unsupported key type %q", block.type)
        }
    }
    {
        let (_, ok) = try_as<asn1::StructuralError>(err)
        if ok {
            return (nil, x509::incorrect_password_error)
        }
    }
    return (result, err)
}

// ParseDSAPrivateKey always returns an error.
//
// Deprecated: DSA is no longer supported.
export function parse_dsa_private_key(der: [byte]) -> (&dsa::PrivateKey, Error) {
    return (nil, errors::new("ssh: DSA keys are not supported"))
}

function unencrypted_open_ssh_key(cipher_name: string, kdf_name: string, kdf_opts: string, priv_key_block: [byte]) -> ([byte], Error) {
    if (kdf_name != "none") or (cipher_name != "none") {
        return (nil, &PassphraseMissingError {})
    }
    if kdf_opts != "" {
        return (nil, errors::new("ssh: invalid openssh private key"))
    }
    return (priv_key_block, nil)
}

function passphrase_protected_open_ssh_key(passphrase: [byte]) -> OpenSSHDecryptFunc {
    return function(cipher_name: string, kdf_name: string, kdf_opts: string, priv_key_block: [byte]) -> ([byte], Error) {
        if (kdf_name == "none") or (cipher_name == "none") {
            return (nil, errors::new("ssh: key is not password protected"))
        }
        if kdf_name != "bcrypt" {
            return (nil, fmt::errorf("ssh: unknown KDF %q, only supports %q", kdf_name, "bcrypt"))
        }
        let opts: struct { export salt: string `json:"Salt" xml:"Salt,xdefault"`, export rounds: uint32 `json:"Rounds" xml:"Rounds,xdefault"` } = struct { export salt: string `json:"Salt" xml:"Salt,xdefault"`, export rounds: uint32 `json:"Rounds" xml:"Rounds,xdefault"` } {}
        {
            let mutable err = unmarshal((kdf_opts as [byte]), &opts)
            if err != nil {
                return (nil, err)
            }
        }
        const MAX_ROUNDS = 1 << 11
        if opts.rounds > MAX_ROUNDS {
            return (nil, fmt::errorf("ssh: bcrypt KDF rounds %d exceed maximum %d", opts.rounds, MAX_ROUNDS))
        }
        let (k, mutable err_1) = bcrypt_pbkdf::key(passphrase, (opts.salt as [byte]), (opts.rounds as integer), 32 + 16)
        if err_1 != nil {
            return (nil, err_1)
        }
        let (key, iv) = (k[..<32], k[32..])
        let (c, _tmp) = aes::new_cipher(key)
        err_1 = _tmp
        if err_1 != nil {
            return (nil, err_1)
        }
        when cipher_name is {
            "aes256-ctr" => {
                let ctr = cipher::new_ctr(c, iv)
                ctr.xor_key_stream(priv_key_block, priv_key_block)
            }
            "aes256-cbc" => {
                if (priv_key_block.length() % c.block_size()) != 0 {
                    return (nil, fmt::errorf("ssh: invalid encrypted private key length, not a multiple of the block size"))
                }
                let cbc = cipher::new_cbc_decrypter(c, iv)
                cbc.crypt_blocks(priv_key_block, priv_key_block)
            }
            _ => {
                return (nil, fmt::errorf("ssh: unknown cipher %q, only supports %q or %q", cipher_name, "aes256-ctr", "aes256-cbc"))
            }
        }
        return (priv_key_block, nil)
    }
}

function unencrypted_open_ssh_marshaler(priv_key_block: [byte]) -> ([byte], string, string, string, Error) {
    let key = generate_open_ssh_padding(priv_key_block, 8)
    return (key, "none", "none", "", nil)
}

function passphrase_protected_open_ssh_marshaler(passphrase: [byte]) -> OpenSSHEncryptFunc {
    return function(priv_key_block: [byte]) -> ([byte], string, string, string, Error) {
        let salt = ([byte])::with_length(16)
        {
            let (_, mutable err) = rand::read(salt)
            if err != nil {
                return (nil, "", "", "", err)
            }
        }
        let opts = struct { export salt: [byte] `json:"Salt" xml:"Salt,xdefault"`, export rounds: uint32 `json:"Rounds" xml:"Rounds,xdefault"` } { salt: salt, rounds: 16 }
        let (k, mutable err_1) = bcrypt_pbkdf::key(passphrase, salt, (opts.rounds as integer), 32 + aes::BLOCK_SIZE)
        if err_1 != nil {
            return (nil, "", "", "", err_1)
        }
        let key_block = generate_open_ssh_padding(priv_key_block, aes::BLOCK_SIZE)
        let dst = ([byte])::with_length(key_block.length())
        let (key, iv) = (k[..<32], k[32..])
        let (block, _tmp) = aes::new_cipher(key)
        err_1 = _tmp
        if err_1 != nil {
            return (nil, "", "", "", err_1)
        }
        let stream = cipher::new_ctr(block, iv)
        stream.xor_key_stream(dst, key_block)
        return (dst, "aes256-ctr", "bcrypt", (marshal(opts) as string), nil)
    }
}

const PRIVATE_KEY_AUTH_MAGIC = "openssh-key-v1\x00"

type OpenSSHDecryptFunc = (cipher_name: string, kdf_name: string, kdf_opts: string, priv_key_block: [byte]) -> ([byte], Error)

type OpenSSHEncryptFunc = (priv_key_block: [byte]) -> ([byte], string, string, string, Error)

struct OpenSSHEncryptedPrivateKey {
    export cipher_name: string `json:"CipherName" xml:"CipherName,xdefault"`,
    export kdf_name: string `json:"KdfName" xml:"KdfName,xdefault"`,
    export kdf_opts: string `json:"KdfOpts" xml:"KdfOpts,xdefault"`,
    export num_keys: uint32 `json:"NumKeys" xml:"NumKeys,xdefault"`,
    export pub_key: [byte] `json:"PubKey" xml:"PubKey,xdefault"`,
    export priv_key_block: [byte] `json:"PrivKeyBlock" xml:"PrivKeyBlock,xdefault"`,
    export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"`,
}

struct OpenSSHPrivateKey {
    export check1: uint32 `json:"Check1" xml:"Check1,xdefault"`,
    export check2: uint32 `json:"Check2" xml:"Check2,xdefault"`,
    export keytype: string `json:"Keytype" xml:"Keytype,xdefault"`,
    export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"`,
}

struct OpenSSHRSAPrivateKey {
    export n: &big::Int `json:"N" xml:"N,xdefault"`,
    export e: &big::Int `json:"E" xml:"E,xdefault"`,
    export d: &big::Int `json:"D" xml:"D,xdefault"`,
    export iqmp: &big::Int `json:"Iqmp" xml:"Iqmp,xdefault"`,
    export p: &big::Int `json:"P" xml:"P,xdefault"`,
    export q: &big::Int `json:"Q" xml:"Q,xdefault"`,
    export comment: string `json:"Comment" xml:"Comment,xdefault"`,
    export pad: [byte] `ssh:"rest" json:"Pad" xml:"Pad,xdefault"`,
}

struct OpenSSHEd25519PrivateKey {
    export pub: [byte] `json:"Pub" xml:"Pub,xdefault"`,
    export priv: [byte] `json:"Priv" xml:"Priv,xdefault"`,
    export comment: string `json:"Comment" xml:"Comment,xdefault"`,
    export pad: [byte] `ssh:"rest" json:"Pad" xml:"Pad,xdefault"`,
}

struct OpenSSHECDSAPrivateKey {
    export curve: string `json:"Curve" xml:"Curve,xdefault"`,
    export pub: [byte] `json:"Pub" xml:"Pub,xdefault"`,
    export d: &big::Int `json:"D" xml:"D,xdefault"`,
    export comment: string `json:"Comment" xml:"Comment,xdefault"`,
    export pad: [byte] `ssh:"rest" json:"Pad" xml:"Pad,xdefault"`,
}

// parseOpenSSHPrivateKey parses an OpenSSH private key, using the decrypt
// function to unwrap the encrypted portion. unencryptedOpenSSHKey can be used
// as the decrypt function to parse an unencrypted private key. See
// https://github.com/openssh/openssh-portable/blob/master/PROTOCOL.key.
function parse_open_ssh_private_key(key: [byte], decrypt: OpenSSHDecryptFunc) -> (crypto::PrivateKey, Error) {
    if (key.length() < PRIVATE_KEY_AUTH_MAGIC.length()) or ((key[..<PRIVATE_KEY_AUTH_MAGIC.length()] as string) != PRIVATE_KEY_AUTH_MAGIC) {
        return (nil, errors::new("ssh: invalid openssh private key format"))
    }
    let remaining = key[PRIVATE_KEY_AUTH_MAGIC.length()..]
    let w: OpenSSHEncryptedPrivateKey = OpenSSHEncryptedPrivateKey {}
    {
        let mutable err = unmarshal(remaining, &w)
        if err != nil {
            return (nil, err)
        }
    }
    if w.num_keys != 1 {
        return (nil, errors::new("ssh: multi-key files are not supported"))
    }
    let (priv_key_block, mutable err_1) = decrypt(w.cipher_name, w.kdf_name, w.kdf_opts, w.priv_key_block)
    if err_1 != nil {
        {
            let (mutable err_2, ok) = try_as<&PassphraseMissingError>(err_1)
            if ok {
                let (pub, err_pub) = parse_public_key(w.pub_key)
                if err_pub != nil {
                    return (nil, fmt::errorf("ssh: failed to parse embedded public key: %w", err_pub))
                }
                err_2.public_key = pub
            }
        }
        return (nil, err_1)
    }
    let pk1: OpenSSHPrivateKey = OpenSSHPrivateKey {}
    {
        let mutable err_3 = unmarshal(priv_key_block, &pk1)
        if (err_3 != nil) or (pk1.check1 != pk1.check2) {
            if w.cipher_name != "none" {
                return (nil, x509::incorrect_password_error)
            }
            return (nil, errors::new("ssh: malformed OpenSSH key"))
        }
    }
    when pk1.keytype is {
        KEY_ALGO_RSA => {
            let key_1: OpenSSHRSAPrivateKey = OpenSSHRSAPrivateKey {}
            {
                let mutable err_4 = unmarshal(pk1.rest, &key_1)
                if err_4 != nil {
                    return (nil, err_4)
                }
            }
            {
                let mutable err_5 = check_open_ssh_key_padding(key_1.pad)
                if err_5 != nil {
                    return (nil, err_5)
                }
            }
            if key_1.n.bit_len() > 16384 {
                return (nil, errors::new("ssh: rsa modulus too large"))
            }
            if (key_1.p.bit_len() > 8192) or (key_1.q.bit_len() > 8192) {
                return (nil, errors::new("ssh: rsa prime too large"))
            }
            if key_1.e.bit_len() > 24 {
                return (nil, errors::new("ssh: exponent too large"))
            }
            let e = key_1.e.int64()
            if (e < 3) or ((e & 1) == 0) {
                return (nil, errors::new("ssh: incorrect exponent"))
            }
            let pk = &rsa::PrivateKey { public_key: rsa::PublicKey { n: key_1.n, e: (e as integer) }, d: key_1.d, primes: ([&big::Int]) { key_1.p, key_1.q } }
            {
                let mutable err_6 = pk.validate()
                if err_6 != nil {
                    return (nil, err_6)
                }
            }
            pk.precompute()
            return (pk, nil)
        }
        KEY_ALGO_ED25519 => {
            let key_2: OpenSSHEd25519PrivateKey = OpenSSHEd25519PrivateKey {}
            {
                let mutable err_7 = unmarshal(pk1.rest, &key_2)
                if err_7 != nil {
                    return (nil, err_7)
                }
            }
            if key_2.priv.length() != ed25519::PRIVATE_KEY_SIZE {
                return (nil, errors::new("ssh: private key unexpected length"))
            }
            {
                let mutable err_8 = check_open_ssh_key_padding(key_2.pad)
                if err_8 != nil {
                    return (nil, err_8)
                }
            }
            let pk_1 = (([byte])::with_length(ed25519::PRIVATE_KEY_SIZE) as ed25519::PrivateKey)
            pk_1.copy_from(key_2.priv)
            return (&pk_1, nil)
        }
        KEY_ALGO_ECDSA256 | KEY_ALGO_ECDSA384 | KEY_ALGO_ECDSA521 => {
            let key_3: OpenSSHECDSAPrivateKey = OpenSSHECDSAPrivateKey {}
            {
                let mutable err_9 = unmarshal(pk1.rest, &key_3)
                if err_9 != nil {
                    return (nil, err_9)
                }
            }
            {
                let mutable err_10 = check_open_ssh_key_padding(key_3.pad)
                if err_10 != nil {
                    return (nil, err_10)
                }
            }
            let mutable curve: elliptic::Curve = nil
            when key_3.curve is {
                "nistp256" => {
                    curve = elliptic::p256()
                }
                "nistp384" => {
                    curve = elliptic::p384()
                }
                "nistp521" => {
                    curve = elliptic::p521()
                }
                _ => {
                    return (nil, errors::new("ssh: unhandled elliptic curve: " + key_3.curve))
                }
            }
            let (x, y) = elliptic::unmarshal(curve, key_3.pub)
            if (x == nil) or (y == nil) {
                return (nil, errors::new("ssh: failed to unmarshal public key"))
            }
            if key_3.d.cmp(curve.params().n) >= 0 {
                return (nil, errors::new("ssh: scalar is out of range"))
            }
            let (x_1, y_1) = curve.scalar_base_mult(key_3.d.bytes())
            if (x_1.cmp(x) != 0) or (y_1.cmp(y) != 0) {
                return (nil, errors::new("ssh: public key does not match private key"))
            }
            return (&ecdsa::PrivateKey { public_key: ecdsa::PublicKey { curve: curve, x: x, y: y }, d: key_3.d }, nil)
        }
        KEY_ALGO_MLDSA44_ED25519 => {
            return parse_open_ssh_composite_private_key(pk1.keytype, pk1.rest)
        }
        _ => {
            return (nil, errors::new("ssh: unhandled key type"))
        }
    }
}

function marshal_open_ssh_private_key(mutable key: crypto::PrivateKey, comment: string, encrypt: OpenSSHEncryptFunc) -> (&pem::Block, Error) {
    let mutable w: OpenSSHEncryptedPrivateKey = OpenSSHEncryptedPrivateKey {}
    let mutable pk1: OpenSSHPrivateKey = OpenSSHPrivateKey {}
    let check: uint32 = 0
    {
        let mutable err = binary::read(rand::reader, binary::big_endian, &check)
        if err != nil {
            return (nil, err)
        }
    }
    pk1.check1 = check
    pk1.check2 = check
    w.num_keys = 1
    {
        let (k, ok) = try_as<&ed25519::PrivateKey>(key)
        if ok {
            key = *k
        }
    }
    when key is {
        &rsa::PrivateKey as k_1 => {
            let e = (&big::Int {}).set_int64((k_1.public_key.e as int64))
            let pub_key = struct { export key_type: string `json:"KeyType" xml:"KeyType,xdefault"`, export e: &big::Int `json:"E" xml:"E,xdefault"`, export n: &big::Int `json:"N" xml:"N,xdefault"` } { key_type: KEY_ALGO_RSA, e: e, n: k_1.public_key.n }
            w.pub_key = marshal(pub_key)
            let mutable key_1 = OpenSSHRSAPrivateKey { n: k_1.public_key.n, e: e, d: k_1.d, iqmp: k_1.precomputed.qinv, p: k_1.primes[0], q: k_1.primes[1], comment: comment }
            pk1.keytype = KEY_ALGO_RSA
            pk1.rest = marshal(key_1)
        }
        ed25519::PrivateKey as k_1 => {
            let pub = ([byte])::with_length(ed25519::PUBLIC_KEY_SIZE)
            let priv = ([byte])::with_length(ed25519::PRIVATE_KEY_SIZE)
            pub.copy_from(k_1[32..])
            priv.copy_from(k_1)
            let pub_key_1 = struct { export key_type: string `json:"KeyType" xml:"KeyType,xdefault"`, export pub: [byte] `json:"Pub" xml:"Pub,xdefault"` } { key_type: KEY_ALGO_ED25519, pub: pub }
            w.pub_key = marshal(pub_key_1)
            let mutable key_2 = OpenSSHEd25519PrivateKey { pub: pub, priv: priv, comment: comment }
            pk1.keytype = KEY_ALGO_ED25519
            pk1.rest = marshal(key_2)
        }
        &ecdsa::PrivateKey as k_1 => {
            let mutable curve: string = ""
            let mutable key_type: string = ""
            {
                let name = k_1.public_key.curve.params().name
                when name is {
                    "P-256" => {
                        curve = "nistp256"
                        key_type = KEY_ALGO_ECDSA256
                    }
                    "P-384" => {
                        curve = "nistp384"
                        key_type = KEY_ALGO_ECDSA384
                    }
                    "P-521" => {
                        curve = "nistp521"
                        key_type = KEY_ALGO_ECDSA521
                    }
                    _ => {
                        return (nil, errors::new("ssh: unhandled elliptic curve " + name))
                    }
                }
            }
            let pub_1 = elliptic::marshal(k_1.public_key.curve, k_1.public_key.x, k_1.public_key.y)
            let pub_key_2 = struct { export key_type: string `json:"KeyType" xml:"KeyType,xdefault"`, export curve: string `json:"Curve" xml:"Curve,xdefault"`, export pub: [byte] `json:"Pub" xml:"Pub,xdefault"` } { key_type: key_type, curve: curve, pub: pub_1 }
            w.pub_key = marshal(pub_key_2)
            let mutable key_3 = OpenSSHECDSAPrivateKey { curve: curve, pub: pub_1, d: k_1.d, comment: comment }
            pk1.keytype = key_type
            pk1.rest = marshal(key_3)
        }
        &CompositePrivateKey as k_1 => {
            let (mutable key_type_1, pub_key_3, rest, mutable err_1) = marshal_open_ssh_composite_private_key(k_1, comment)
            if err_1 != nil {
                return (nil, err_1)
            }
            w.pub_key = pub_key_3
            pk1.keytype = key_type_1
            pk1.rest = rest
        }
        _ => {
            let k_1 = key
            return (nil, fmt::errorf("ssh: unsupported key type %T", k_1))
        }
    }
    let mutable err_2: Error = nil
    (w.priv_key_block, w.cipher_name, w.kdf_name, w.kdf_opts, err_2) = encrypt(marshal(pk1))
    if err_2 != nil {
        return (nil, err_2)
    }
    let b = marshal(w)
    let block = &pem::Block { type: "OPENSSH PRIVATE KEY", bytes: (PRIVATE_KEY_AUTH_MAGIC as [byte]).extend(b) }
    return (block, nil)
}

function check_open_ssh_key_padding(pad: [byte]) -> Error {
    for (i, b) in pad {
        if (b as integer) != (i + 1) {
            return errors::new("ssh: padding not as expected")
        }
    }
    return nil
}

function generate_open_ssh_padding(mutable block: [byte], block_size: integer) -> [byte] {
    {
        let (mutable i, l) = (0, block.length())
        while ((l + i) % block_size) != 0 {
            block = block.appending(((i + 1) as byte))
            i += 1
        }
    }
    return block
}

// FingerprintLegacyMD5 returns the user presentation of the key's
// fingerprint as described by RFC 4716 section 4.
export function fingerprint_legacy_md5(pub_key: PublicKey) -> string {
    let md5sum = md5::sum(pub_key.marshal())
    let mutable hexarray = ([string])::with_length(md5sum.length())
    for (i, c) in md5sum {
        hexarray[i] = hex::encode_to_string(([byte]) { c })
    }
    return strings::join(hexarray, ":")
}

// FingerprintSHA256 returns the user presentation of the key's
// fingerprint as unpadded base64 encoded sha256 hash.
// This format was introduced from OpenSSH 6.8.
// https://www.openssh.com/txt/release-6.8
// https://tools.ietf.org/html/rfc4648#section-3.2 (unpadded base64 encoding)
export function fingerprint_sha256(pub_key: PublicKey) -> string {
    let sha256sum = sha256::sum256(pub_key.marshal())
    let hash = base64::raw_std_encoding.encode_to_string(sha256sum[..])
    return "SHA256:" + hash
}
