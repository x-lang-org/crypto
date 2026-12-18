// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build go1.27 && !fips140v1.0

module ssh

import bytes
import crypto
import crypto.ed25519
import crypto.mldsa
import crypto.sha512
import errors
import fmt
import io

// mldsaKeyAlgos are the public key algorithms based on ML-DSA implemented by
// this package.
let mldsa_key_algos = ([string]) { KEY_ALGO_MLDSA44, KEY_ALGO_MLDSA65, KEY_ALGO_MLDSA87, KEY_ALGO_MLDSA44_ED25519 }

// mldsaCertAlgos are the certificate algorithms for the keys in mldsaKeyAlgos.
let mldsa_cert_algos = ([string]) { CERT_ALGO_MLDSA44V01_GO, CERT_ALGO_MLDSA65V01_GO, CERT_ALGO_MLDSA87V01_GO, CERT_ALGO_MLDSA44_ED25519 }

let err_not_mldsa_key = errors::new("ssh: not an ML-DSA key")

// mldsaParameters returns the ML-DSA parameter set for the given public key
// algorithm name.
function mldsa_parameters(algo: string) -> (mldsa::Parameters, Error) {
    when algo is {
        KEY_ALGO_MLDSA44 => {
            return (mldsa::mldsa44(), nil)
        }
        KEY_ALGO_MLDSA65 => {
            return (mldsa::mldsa65(), nil)
        }
        KEY_ALGO_MLDSA87 => {
            return (mldsa::mldsa87(), nil)
        }
        _ => {
            return (mldsa::Parameters {}, fmt::errorf("ssh: not an ML-DSA algorithm: %q", algo))
        }
    }
}

// mldsaKeyAlgo returns the public key algorithm name for the given ML-DSA
// parameter set.
function mldsa_key_algo(params: mldsa::Parameters) -> string {
    when params is {
        mldsa::mldsa44() => {
            return KEY_ALGO_MLDSA44
        }
        mldsa::mldsa65() => {
            return KEY_ALGO_MLDSA65
        }
        mldsa::mldsa87() => {
            return KEY_ALGO_MLDSA87
        }
        _ => {
            panic("ssh: internal error: unknown ML-DSA parameter set: " + params.string())
        }
    }
}

// mldsaPublicKey implements PublicKey for the ML-DSA algorithms of [SSH-MLDSA].
struct MldsaPublicKey {
    key: &mldsa::PublicKey,
}

export function (k: &MldsaPublicKey).type() -> string {
    return mldsa_key_algo(k.key.parameters())
}

function parse_mldsa(in: [byte], algo: string) -> (PublicKey, [byte], Error) {
    let mutable err: Error = nil
    _ = err
    let (params, _tmp) = mldsa_parameters(algo)
    err = _tmp
    if err != nil {
        return (nil, nil, err)
    }
    let w: struct { export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } = struct { export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } {}
    {
        let mutable err_1 = unmarshal(in, &w)
        if err_1 != nil {
            return (nil, nil, err_1)
        }
    }
    let (key, _tmp_1) = mldsa::new_public_key(params, w.key_bytes)
    err = _tmp_1
    if err != nil {
        return (nil, nil, fmt::errorf("ssh: invalid %s public key: %v", params, err))
    }
    return (&MldsaPublicKey { key: key }, w.rest, nil)
}

export function (k: &MldsaPublicKey).marshal() -> [byte] {
    let w = struct { export name: string `json:"Name" xml:"Name,xdefault"`, export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"` } { name: k.type(), key_bytes: k.key.bytes() }
    return marshal(&w)
}

export function (k: &MldsaPublicKey).verify(b: [byte], sig: &Signature) -> Error {
    if sig.format != k.type() {
        return fmt::errorf("ssh: signature type %q for key type %q", sig.format, k.type())
    }
    {
        let err = mldsa::verify(k.key, b, sig.blob, nil)
        if err != nil {
            return errors::new("ssh: signature did not verify")
        }
    }
    return nil
}

export function (k: &MldsaPublicKey).crypto_public_key() -> crypto::PublicKey {
    return k.key
}

// newMLDSAPublicKey returns a PublicKey wrapping key.
function new_mldsa_public_key(key: crypto::PublicKey) -> (PublicKey, Error) {
    when key is {
        &mldsa::PublicKey as k => {
            if (k == nil) or (*k == (mldsa::PublicKey {})) {
                return (nil, errors::new("ssh: invalid ML-DSA public key"))
            }
            return (&MldsaPublicKey { key: k }, nil)
        }
        _ => {
            return (nil, err_not_mldsa_key)
        }
    }
}

// newSSHCompositePublicKey returns a PublicKey wrapping key.
function new_ssh_composite_public_key(key: &CompositePublicKey) -> (PublicKey, Error) {
    if (key == nil) or (key.mldsa == nil) {
        return (nil, errors::new("ssh: invalid composite public key"))
    }
    return (&SshCompositePublicKey { key: key }, nil)
}

// sshCompositePublicKey implements PublicKey for the composite algorithms of
// [SSH-COMPOSITE-SIGS].
struct SshCompositePublicKey {
    key: &CompositePublicKey,
}

export function (k: &SshCompositePublicKey).type() -> string {
    return k.key.params.algo
}

function parse_composite(in: [byte], algo: string) -> (PublicKey, [byte], Error) {
    let mutable err: Error = nil
    _ = err
    let w: struct { export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } = struct { export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"`, export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"` } {}
    {
        let mutable err_1 = unmarshal(in, &w)
        if err_1 != nil {
            return (nil, nil, err_1)
        }
    }
    let (key, _tmp) = new_composite_public_key(algo, w.key_bytes)
    err = _tmp
    if err != nil {
        return (nil, nil, err)
    }
    return (&SshCompositePublicKey { key: key }, w.rest, nil)
}

export function (k: &SshCompositePublicKey).marshal() -> [byte] {
    let w = struct { export name: string `json:"Name" xml:"Name,xdefault"`, export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"` } { name: k.type(), key_bytes: k.key.bytes_1() }
    return marshal(&w)
}

export function (k: &SshCompositePublicKey).verify(b: [byte], sig: &Signature) -> Error {
    if sig.format != k.type() {
        return fmt::errorf("ssh: signature type %q for key type %q", sig.format, k.type())
    }
    return k.key.verify_1(b, nil, sig.blob)
}

export function (k: &SshCompositePublicKey).crypto_public_key() -> crypto::PublicKey {
    return k.key
}

struct OpenSSHCompositePrivateKey {
    export pub: [byte] `json:"Pub" xml:"Pub,xdefault"`,
    export priv: [byte] `json:"Priv" xml:"Priv,xdefault"`,
    export comment: string `json:"Comment" xml:"Comment,xdefault"`,
    export pad: [byte] `ssh:"rest" json:"Pad" xml:"Pad,xdefault"`,
}

// parseOpenSSHCompositePrivateKey parses the key fields of an OpenSSH private
// key of the composite algorithm algo.
function parse_open_ssh_composite_private_key(algo: string, in: [byte]) -> (crypto::PrivateKey, Error) {
    let key: OpenSSHCompositePrivateKey = OpenSSHCompositePrivateKey {}
    {
        let err = unmarshal(in, &key)
        if err != nil {
            return (nil, err)
        }
    }
    {
        let err_1 = check_open_ssh_key_padding(key.pad)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    let (pk, err_2) = new_composite_private_key(algo, key.priv)
    if err_2 != nil {
        return (nil, err_2)
    }
    if not bytes::equal(pk.public_key_1().bytes_1(), key.pub) {
        return (nil, errors::new("ssh: public key does not match private key"))
    }
    return (pk, nil)
}

// marshalOpenSSHCompositePrivateKey returns the key type, the public key blob
// and the key fields of an OpenSSH private key for key.
function marshal_open_ssh_composite_private_key(k: &CompositePrivateKey, comment: string) -> (string, [byte], [byte], Error) {
    let mutable key_type: string = ""
    _ = key_type
    let mutable pub_key: [byte] = nil
    _ = pub_key
    let mutable rest: [byte] = nil
    _ = rest
    if (k == nil) or (k.mldsa == nil) {
        return ("", nil, nil, errors::new("ssh: invalid composite private key"))
    }
    key_type = k.algorithm()
    let pub = k.public_key_1().bytes_1()
    pub_key = marshal(struct { export key_type: string `json:"KeyType" xml:"KeyType,xdefault"`, export pub: [byte] `json:"Pub" xml:"Pub,xdefault"` } { key_type: key_type, pub: pub })
    rest = marshal(OpenSSHCompositePrivateKey { pub: pub, priv: k.bytes(), comment: comment })
    return (key_type, pub_key, rest, nil)
}

// compositePrefix is the prefix of the message representative M' of
// [SSH-COMPOSITE-SIGS], Section 4.2.2.
const COMPOSITE_PREFIX = "CompositeAlgorithmSignatures2025"

// compositeParams describes a composite algorithm of [SSH-COMPOSITE-SIGS].
struct CompositeParams {
    algo: string,
    label: string,
    mldsa: mldsa::Parameters,
}

let composite_algos = ({string: &CompositeParams}) { KEY_ALGO_MLDSA44_ED25519: &CompositeParams { algo: KEY_ALGO_MLDSA44_ED25519, label: "COMPSIG-MLDSA44-Ed25519-SHA512", mldsa: mldsa::mldsa44() } }

function composite_params_for_algo(algo: string) -> (&CompositeParams, Error) {
    let (p, ok) = composite_algos[algo]
    if not ok {
        return (nil, fmt::errorf("ssh: unsupported composite algorithm %q: %w", algo, errors::err_unsupported))
    }
    return (p, nil)
}

function (p: &CompositeParams).private_key_size() -> integer {
    return mldsa::PRIVATE_KEY_SIZE + ed25519::SEED_SIZE
}

function (p: &CompositeParams).public_key_size() -> integer {
    return p.mldsa.public_key_size() + ed25519::PUBLIC_KEY_SIZE
}

function (p: &CompositeParams).signature_size() -> integer {
    return p.mldsa.signature_size() + ed25519::SIGNATURE_SIZE
}

// message returns the message representative M' of [SSH-COMPOSITE-SIGS],
// Section 4.2.2.
function (p: &CompositeParams).message(message: [byte], ctx: [byte]) -> ([byte], Error) {
    if ctx.length() > 255 {
        return (nil, errors::new("ssh: context too long"))
    }
    let h = sha512::sum512(message)
    let mutable m = ([byte])::with_capacity(COMPOSITE_PREFIX.length() + p.label.length() + 1 + ctx.length() + h.length())
    m = m.extend(COMPOSITE_PREFIX)
    m = m.extend(p.label)
    m = m.appending((ctx.length() as byte))
    m = m.extend(ctx)
    return (m.extend(h[..]), nil)
}

// CompositePrivateKey is a private key of a composite algorithm of
// [SSH-COMPOSITE-SIGS], such as [KeyAlgoMLDSA44Ed25519]. It implements
// [crypto.Signer].
//
// A CompositePrivateKey is safe for concurrent use.
export struct CompositePrivateKey {
    params: &CompositeParams,
    mldsa: &mldsa::PrivateKey,
    ed25519: ed25519::PrivateKey,
}

// CompositePublicKey is a public key of a composite algorithm of
// [SSH-COMPOSITE-SIGS].
//
// A CompositePublicKey is safe for concurrent use.
export struct CompositePublicKey {
    params: &CompositeParams,
    mldsa: &mldsa::PublicKey,
    ed25519: ed25519::PublicKey,
}

// GenerateCompositeKey generates a new private key for the composite
// algorithm algo, drawing random bytes from a secure source. The only
// supported algorithm is [KeyAlgoMLDSA44Ed25519].
//
// It returns an error wrapping [errors.ErrUnsupported] if algo is not a
// supported composite algorithm, before Go 1.27, or when using the FIPS 140-3
// Go Cryptographic Module v1.0.0.
export function generate_composite_key(algo: string) -> (&CompositePrivateKey, Error) {
    let (p, mutable err) = composite_params_for_algo(algo)
    if err != nil {
        return (nil, err)
    }
    let (mk, _tmp) = mldsa::generate_key(p.mldsa)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    let (_, ek, _tmp_1) = ed25519::generate_key(nil)
    err = _tmp_1
    if err != nil {
        return (nil, err)
    }
    return (&CompositePrivateKey { params: p, mldsa: mk, ed25519: ek }, nil)
}

// NewCompositePrivateKey decodes a private key of the composite algorithm
// algo from its composite raw private key, defined in [SSH-COMPOSITE-SIGS],
// Section 4.1. For [KeyAlgoMLDSA44Ed25519], that is the 32-byte ML-DSA-44
// seed followed by the 32-byte Ed25519 seed. The component private keys must
// not be reused in a standalone key or in another composite key.
//
// It returns an error wrapping [errors.ErrUnsupported] if algo is not a
// supported composite algorithm, before Go 1.27, or when using the FIPS 140-3
// Go Cryptographic Module v1.0.0.
export function new_composite_private_key(algo: string, key: [byte]) -> (&CompositePrivateKey, Error) {
    let (p, mutable err) = composite_params_for_algo(algo)
    if err != nil {
        return (nil, err)
    }
    if key.length() != p.private_key_size() {
        return (nil, fmt::errorf("ssh: invalid %s private key size %d", algo, key.length()))
    }
    let (mk, _tmp) = mldsa::new_private_key(p.mldsa, key[..<mldsa::PRIVATE_KEY_SIZE])
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    let ek = ed25519::new_key_from_seed(key[mldsa::PRIVATE_KEY_SIZE..])
    return (&CompositePrivateKey { params: p, mldsa: mk, ed25519: ek }, nil)
}

// Algorithm returns the public key algorithm of k, such as
// [KeyAlgoMLDSA44Ed25519].
export function (k: &CompositePrivateKey).algorithm() -> string {
    if k.params == nil {
        return ""
    }
    return k.params.algo
}

// Bytes returns the composite raw private key of k, as accepted by
// [NewCompositePrivateKey].
export function (k: &CompositePrivateKey).bytes() -> [byte] {
    if k.mldsa == nil {
        return nil
    }
    let mutable b = ([byte])::with_capacity(k.params.private_key_size())
    b = b.extend(k.mldsa.bytes())
    return b.extend(k.ed25519.seed())
}

// Public returns the corresponding [*CompositePublicKey].
export function (k: &CompositePrivateKey).public() -> crypto::PublicKey {
    return k.public_key_1()
}

function (k: &CompositePrivateKey).public_key_1() -> &CompositePublicKey {
    if k.mldsa == nil {
        return &CompositePublicKey {}
    }
    return &CompositePublicKey { params: k.params, mldsa: k.mldsa.public_key(), ed25519: assert_as<ed25519::PublicKey>(k.ed25519.public()) }
}

// Equal reports whether k and x are the same key.
export function (k: &CompositePrivateKey).equal(x: crypto::PrivateKey) -> boolean {
    let (xk, ok) = try_as<&CompositePrivateKey>(x)
    if not ok or (xk == nil) or (k.mldsa == nil) {
        return false
    }
    return k.mldsa.equal(xk.mldsa) and k.ed25519.equal(xk.ed25519)
}

// Sign returns the composite signature of message with an empty context,
// defined in [SSH-COMPOSITE-SIGS], Section 4.2.2, not encoded in the SSH
// signature format. For [KeyAlgoMLDSA44Ed25519], that is the 2420-byte
// ML-DSA-44 signature followed by the 64-byte Ed25519 signature. The message
// is signed directly and must not be pre-hashed: opts.HashFunc must return
// zero. rand is ignored.
export function (k: &CompositePrivateKey).sign(rand: io::Reader, message: [byte], opts: crypto::SignerOpts) -> ([byte], Error) {
    if (opts != nil) and (opts.hash_func() != 0) {
        return (nil, errors::new("ssh: composite keys cannot sign hashed messages"))
    }
    let mutable ctx: string = ""
    when opts is {
        &mldsa::Options as o => {
            if o != nil {
                ctx = o.context
            }
        }
        &ed25519::Options as o => {
            ctx = o.context
        }
    }
    if ctx != "" {
        return (nil, errors::new("ssh: composite keys don't support signature contexts"))
    }
    if k.mldsa == nil {
        return (nil, errors::new("ssh: invalid composite private key"))
    }
    return k.sign_1(message, nil)
}

function (k: &CompositePrivateKey).sign_1(message: [byte], ctx: [byte]) -> ([byte], Error) {
    let (m, mutable err) = k.params.message(message, ctx)
    if err != nil {
        return (nil, err)
    }
    let (sig, _tmp) = k.mldsa.sign(nil, m, &mldsa::Options { context: k.params.label })
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    return (sig.extend(ed25519::sign(k.ed25519, m)), nil)
}

// newCompositePublicKey decodes a public key of the composite algorithm algo
// from its encoding in [SSH-COMPOSITE-SIGS].
function new_composite_public_key(algo: string, encoding: [byte]) -> (&CompositePublicKey, Error) {
    let (p, mutable err) = composite_params_for_algo(algo)
    if err != nil {
        return (nil, err)
    }
    if encoding.length() != p.public_key_size() {
        return (nil, fmt::errorf("ssh: invalid %s public key size %d", algo, encoding.length()))
    }
    let n = p.mldsa.public_key_size()
    let (mk, _tmp) = mldsa::new_public_key(p.mldsa, encoding[..<n])
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    let ek = bytes::clone(encoding[n..])
    return (&CompositePublicKey { params: p, mldsa: mk, ed25519: ek }, nil)
}

// Algorithm returns the public key algorithm of k, such as
// [KeyAlgoMLDSA44Ed25519].
export function (k: &CompositePublicKey).algorithm() -> string {
    if k.params == nil {
        return ""
    }
    return k.params.algo
}

function (k: &CompositePublicKey).bytes_1() -> [byte] {
    let mutable b = ([byte])::with_capacity(k.params.public_key_size())
    b = b.extend(k.mldsa.bytes())
    return b.extend(k.ed25519)
}

// Equal reports whether k and x are the same key.
export function (k: &CompositePublicKey).equal(x: crypto::PublicKey) -> boolean {
    let (xk, ok) = try_as<&CompositePublicKey>(x)
    if not ok or (xk == nil) or (k.mldsa == nil) {
        return false
    }
    return k.mldsa.equal(xk.mldsa) and k.ed25519.equal(xk.ed25519)
}

function (k: &CompositePublicKey).verify_1(message: [byte], ctx: [byte], sig: [byte]) -> Error {
    if sig.length() != k.params.signature_size() {
        return errors::new("ssh: signature did not verify")
    }
    let (m, err) = k.params.message(message, ctx)
    if err != nil {
        return err
    }
    let n = k.params.mldsa.signature_size()
    let mldsa_err = mldsa::verify(k.mldsa, m, sig[..<n], &mldsa::Options { context: k.params.label })
    let ed25519_ok = ed25519::verify(k.ed25519, m, sig[n..])
    if (mldsa_err != nil) or not ed25519_ok {
        return errors::new("ssh: signature did not verify")
    }
    return nil
}
