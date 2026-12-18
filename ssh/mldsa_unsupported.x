// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build !go1.27 || fips140v1.0

module ssh

import crypto
import errors
import fmt
import io

let mutable mldsa_key_algos: [string]
let mutable mldsa_cert_algos: [string]

let err_mldsa_unsupported = fmt::errorf("ssh: ML-DSA is not available in this build: %w", errors::err_unsupported)

let err_not_mldsa_key = errors::new("ssh: not an ML-DSA key")

function parse_mldsa(in: [byte], algo: string) -> (PublicKey, [byte], Error) {
    return (nil, nil, err_mldsa_unsupported)
}

function parse_composite(in: [byte], algo: string) -> (PublicKey, [byte], Error) {
    return (nil, nil, err_mldsa_unsupported)
}

function parse_open_ssh_composite_private_key(algo: string, in: [byte]) -> (crypto::PrivateKey, Error) {
    return (nil, err_mldsa_unsupported)
}

function marshal_open_ssh_composite_private_key(k: &CompositePrivateKey, comment: string) -> (string, [byte], [byte], Error) {
    return ("", nil, nil, err_mldsa_unsupported)
}

function new_mldsa_public_key(key: crypto::PublicKey) -> (PublicKey, Error) {
    return (nil, err_not_mldsa_key)
}

function new_ssh_composite_public_key(key: &CompositePublicKey) -> (PublicKey, Error) {
    return (nil, err_mldsa_unsupported)
}

// CompositePrivateKey is a private key of a composite algorithm of
// [SSH-COMPOSITE-SIGS], such as [KeyAlgoMLDSA44Ed25519]. It implements
// [crypto.Signer].
//
// A CompositePrivateKey is safe for concurrent use.
export struct CompositePrivateKey {
    _: [() -> unit; 0],
}

// CompositePublicKey is a public key of a composite algorithm of
// [SSH-COMPOSITE-SIGS].
//
// A CompositePublicKey is safe for concurrent use.
export struct CompositePublicKey {
    _: [() -> unit; 0],
}

// GenerateCompositeKey generates a new private key for the composite
// algorithm algo, drawing random bytes from a secure source. The only
// supported algorithm is [KeyAlgoMLDSA44Ed25519].
//
// It returns an error wrapping [errors.ErrUnsupported] if algo is not a
// supported composite algorithm, before Go 1.27, or when using the FIPS 140-3
// Go Cryptographic Module v1.0.0.
export function generate_composite_key(algo: string) -> (&CompositePrivateKey, Error) {
    return (nil, err_mldsa_unsupported)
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
    return (nil, err_mldsa_unsupported)
}

// Algorithm returns the public key algorithm of k, such as
// [KeyAlgoMLDSA44Ed25519].
export function (k: &CompositePrivateKey).algorithm() -> string {
    return ""
}

// Bytes returns the composite raw private key of k, as accepted by
// [NewCompositePrivateKey].
export function (k: &CompositePrivateKey).bytes() -> [byte] {
    return nil
}

// Public returns the corresponding [*CompositePublicKey].
export function (k: &CompositePrivateKey).public() -> crypto::PublicKey {
    return &CompositePublicKey {}
}

// Equal reports whether k and x are the same key.
export function (k: &CompositePrivateKey).equal(x: crypto::PrivateKey) -> boolean {
    return false
}

// Sign returns the composite signature of message with an empty context,
// defined in [SSH-COMPOSITE-SIGS], Section 4.2.2, not encoded in the SSH
// signature format. For [KeyAlgoMLDSA44Ed25519], that is the 2420-byte
// ML-DSA-44 signature followed by the 64-byte Ed25519 signature. The message
// is signed directly and must not be pre-hashed: opts.HashFunc must return
// zero. rand is ignored.
export function (k: &CompositePrivateKey).sign(rand: io::Reader, message: [byte], opts: crypto::SignerOpts) -> ([byte], Error) {
    return (nil, err_mldsa_unsupported)
}

// Algorithm returns the public key algorithm of k, such as
// [KeyAlgoMLDSA44Ed25519].
export function (k: &CompositePublicKey).algorithm() -> string {
    return ""
}

// Equal reports whether k and x are the same key.
export function (k: &CompositePublicKey).equal(x: crypto::PublicKey) -> boolean {
    return false
}
