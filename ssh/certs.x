// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import bytes
import errors
import fmt
import io
import net
import slices
import sort
import time

// Certificate algorithm names from [PROTOCOL.certkeys]. These values can appear
// in Certificate.Type, PublicKey.Type, and ClientConfig.HostKeyAlgorithms.
// Unlike key algorithm names, these are not passed to AlgorithmSigner nor
// returned by MultiAlgorithmSigner and don't appear in the Signature.Format
// field.
export const CERT_ALGO_RS_AV01 = "ssh-rsa-cert-v01@openssh.com"
// Deprecated: DSA is no longer supported.
export const CERT_ALGO_DS_AV01 = INSECURE_CERT_ALGO_DS_AV01
// Deprecated: DSA is no longer supported.
export const INSECURE_CERT_ALGO_DS_AV01 = "ssh-dss-cert-v01@openssh.com"
export const CERT_ALGO_ECDSA256V01 = "ecdsa-sha2-nistp256-cert-v01@openssh.com"
export const CERT_ALGO_ECDSA384V01 = "ecdsa-sha2-nistp384-cert-v01@openssh.com"
export const CERT_ALGO_ECDSA521V01 = "ecdsa-sha2-nistp521-cert-v01@openssh.com"
export const CERT_ALGO_SKECDSA256V01 = "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"
export const CERT_ALGO_ED25519V01 = "ssh-ed25519-cert-v01@openssh.com"
export const CERT_ALGO_SKED25519V01 = "sk-ssh-ed25519-cert-v01@openssh.com"
// CertAlgoMLDSA44v01Go, CertAlgoMLDSA65v01Go and CertAlgoMLDSA87v01Go
// are certificate algorithms based on ML-DSA. No specification defines
// them, so these are vendor names as per RFC 4251, Section 4.2. The
// format is that of [SSH-CERTS], with the public key encoded as in
// [SSH-MLDSA], Section 4.
export const CERT_ALGO_MLDSA44V01_GO = "ssh-mldsa-44-cert-v01@golang.org"
export const CERT_ALGO_MLDSA65V01_GO = "ssh-mldsa-65-cert-v01@golang.org"
export const CERT_ALGO_MLDSA87V01_GO = "ssh-mldsa-87-cert-v01@golang.org"
// CertAlgoMLDSA44Ed25519 is the certificate algorithm for
// [KeyAlgoMLDSA44Ed25519] keys of [SSH-COMPOSITE-SIGS].
export const CERT_ALGO_MLDSA44_ED25519 = "ssh-mldsa44-ed25519-cert"
// CertAlgoRSASHA256v01 and CertAlgoRSASHA512v01 can't appear as a
// Certificate.Type (or PublicKey.Type), but only in
// ClientConfig.HostKeyAlgorithms.
export const CERT_ALGO_RSASHA256V01 = "rsa-sha2-256-cert-v01@openssh.com"
export const CERT_ALGO_RSASHA512V01 = "rsa-sha2-512-cert-v01@openssh.com"

// Deprecated: use CertAlgoRSAv01.
export const CERT_SIG_ALGO_RS_AV01 = CERT_ALGO_RS_AV01
// Deprecated: use CertAlgoRSASHA256v01.
export const CERT_SIG_ALGO_RSASHA2256V01 = CERT_ALGO_RSASHA256V01
// Deprecated: use CertAlgoRSASHA512v01.
export const CERT_SIG_ALGO_RSASHA2512V01 = CERT_ALGO_RSASHA512V01

// Certificate types distinguish between host and user
// certificates. The values can be set in the CertType field of
// Certificate.
export const USER_CERT = 1
export const HOST_CERT = 2

// Signature represents a cryptographic signature.
export struct Signature {
    export format: string `json:"Format" xml:"Format,xdefault"`,
    export blob: [byte] `json:"Blob" xml:"Blob,xdefault"`,
    export rest: [byte] `ssh:"rest" json:"Rest" xml:"Rest,xdefault"`,
}

// CertTimeInfinity can be used for OpenSSHCertV01.ValidBefore to indicate that
// a certificate does not expire.
export const CERT_TIME_INFINITY = (1 << 64) - 1

// An Certificate represents an OpenSSH certificate as defined in
// [PROTOCOL.certkeys]?rev=1.8. The Certificate type implements the
// PublicKey interface, so it can be unmarshaled using
// ParsePublicKey.
export struct Certificate {
    export nonce: [byte] `json:"Nonce" xml:"Nonce,xdefault"`,
    export key: PublicKey `json:"Key" xml:"Key,xdefault"`,
    export serial: uint64 `json:"Serial" xml:"Serial,xdefault"`,
    export cert_type: uint32 `json:"CertType" xml:"CertType,xdefault"`,
    export key_id: string `json:"KeyId" xml:"KeyId,xdefault"`,
    export valid_principals: [string] `json:"ValidPrincipals" xml:"ValidPrincipals,xdefault"`,
    export valid_after: uint64 `json:"ValidAfter" xml:"ValidAfter,xdefault"`,
    export valid_before: uint64 `json:"ValidBefore" xml:"ValidBefore,xdefault"`,
    export Permissions,
    export reserved: [byte] `json:"Reserved" xml:"Reserved,xdefault"`,
    export signature_key: PublicKey `json:"SignatureKey" xml:"SignatureKey,xdefault"`,
    export signature: &Signature `json:"Signature" xml:"Signature,xdefault"`,
}

// genericCertData holds the key-independent part of the certificate data.
// Overall, certificates contain an nonce, public key fields and
// key-independent fields.
struct GenericCertData {
    export serial: uint64 `json:"Serial" xml:"Serial,xdefault"`,
    export cert_type: uint32 `json:"CertType" xml:"CertType,xdefault"`,
    export key_id: string `json:"KeyId" xml:"KeyId,xdefault"`,
    export valid_principals: [byte] `json:"ValidPrincipals" xml:"ValidPrincipals,xdefault"`,
    export valid_after: uint64 `json:"ValidAfter" xml:"ValidAfter,xdefault"`,
    export valid_before: uint64 `json:"ValidBefore" xml:"ValidBefore,xdefault"`,
    export critical_options: [byte] `json:"CriticalOptions" xml:"CriticalOptions,xdefault"`,
    export extensions: [byte] `json:"Extensions" xml:"Extensions,xdefault"`,
    export reserved: [byte] `json:"Reserved" xml:"Reserved,xdefault"`,
    export signature_key: [byte] `json:"SignatureKey" xml:"SignatureKey,xdefault"`,
    export signature: [byte] `json:"Signature" xml:"Signature,xdefault"`,
}

function marshal_string_list(namelist: [string]) -> [byte] {
    let mutable to: [byte] = nil
    for name in namelist {
        let s = struct { export n: string `json:"N" xml:"N,xdefault"` } { n: name }
        to = to.extend(marshal(&s))
    }
    return to
}

struct OptionsTuple {
    export key: string `json:"Key" xml:"Key,xdefault"`,
    export value: [byte] `json:"Value" xml:"Value,xdefault"`,
}

struct OptionsTupleValue {
    export value: string `json:"Value" xml:"Value,xdefault"`,
}

// serialize a map of critical options or extensions
// issue #10569 - per [PROTOCOL.certkeys] and SSH implementation,
// we need two length prefixes for a non-empty string value
function marshal_tuples(tups: {string: string}) -> [byte] {
    let mutable keys = ([string])::with_capacity(tups.length())
    for (key, _) in tups {
        keys = keys.appending(key)
    }
    sort::strings(keys)
    let mutable ret: [byte] = nil
    for key_1 in keys {
        let mutable s = OptionsTuple { key: key_1 }
        {
            let value = tups[key_1]
            if value.length() > 0 {
                s.value = marshal(&OptionsTupleValue { value: value })
            }
        }
        ret = ret.extend(marshal(&s))
    }
    return ret
}

// issue #10569 - per [PROTOCOL.certkeys] and SSH implementation,
// we need two length prefixes for a non-empty option value
function parse_tuples(mutable in: [byte]) -> ({string: string}, Error) {
    let mutable tups = ({string: string})::new()
    let mutable last_key: string = ""
    let mutable have_last_key: boolean = false
    while in.length() > 0 {
        let mutable key: [byte] = nil
        let mutable val: [byte] = nil
        let mutable extra: [byte] = nil
        let mutable ok: boolean = false
        {
            (key, in, ok) = parse_string(in)
            if not ok {
                return (nil, err_short_read)
            }
        }
        let key_str = (key as string)
        if have_last_key and (key_str <= last_key) {
            return (nil, fmt::errorf("ssh: certificate options are not in lexical order"))
        }
        (last_key, have_last_key) = (key_str, true)
        {
            (val, in, ok) = parse_string(in)
            if not ok {
                return (nil, err_short_read)
            }
        }
        if val.length() > 0 {
            (val, extra, ok) = parse_string(val)
            if not ok {
                return (nil, err_short_read)
            }
            if extra.length() > 0 {
                return (nil, fmt::errorf("ssh: unexpected trailing data after certificate option value"))
            }
            tups[key_str] = (val as string)
        } else {
            tups[key_str] = ""
        }
    }
    return (tups, nil)
}

function parse_cert(in: [byte], priv_algo: string) -> (&Certificate, Error) {
    let (nonce, mutable rest, mutable ok) = parse_string(in)
    if not ok {
        return (nil, err_short_read)
    }
    let (key, _tmp, mutable err) = parse_pub_key(rest, priv_algo)
    rest = _tmp
    if err != nil {
        return (nil, err)
    }
    let g: GenericCertData = GenericCertData {}
    {
        let mutable err_1 = unmarshal(rest, &g)
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    let mutable c = &Certificate { nonce: nonce, key: key, serial: g.serial, cert_type: g.cert_type, key_id: g.key_id, valid_after: g.valid_after, valid_before: g.valid_before }
    {
        let mutable principals = g.valid_principals
        while principals.length() > 0 {
            let (principal, mutable rest_1, mutable ok_1) = parse_string(principals)
            if not ok_1 {
                return (nil, err_short_read)
            }
            c.valid_principals = c.valid_principals.appending((principal as string))
            principals = rest_1
        }
    }
    (c.critical_options, err) = parse_tuples(g.critical_options)
    if err != nil {
        return (nil, err)
    }
    (c.extensions, err) = parse_tuples(g.extensions)
    if err != nil {
        return (nil, err)
    }
    c.reserved = g.reserved
    {
        let (sig_algo, _, mutable ok_2) = parse_string(g.signature_key)
        if not ok_2 {
            return (nil, err_short_read)
        } else {
            {
                let (_, mutable ok_3) = cert_key_algo_names[(sig_algo as string)]
                if ok_3 {
                    return (nil, fmt::errorf("ssh: the signature key type %q is invalid for certificates", sig_algo))
                }
            }
        }
    }
    let (k, _tmp_1) = parse_public_key(g.signature_key)
    err = _tmp_1
    if err != nil {
        return (nil, err)
    }
    c.signature_key = k
    (c.signature, rest, ok) = parse_signature_body(g.signature)
    if not ok or (rest.length() > 0) {
        return (nil, errors::new("ssh: signature parse error"))
    }
    return (c, nil)
}

struct OpenSSHCertSigner {
    pub: &Certificate,
    signer: Signer,
}

struct AlgorithmOpenSSHCertSigner {
    private &OpenSSHCertSigner,
    algorithm_signer: AlgorithmSigner,
}

// NewCertSigner returns a Signer that signs with the given Certificate, whose
// private key is held by signer. It returns an error if the public key in cert
// doesn't match the key used by signer.
export function new_cert_signer(cert: &Certificate, signer: Signer) -> (Signer, Error) {
    if not bytes::equal(cert.key.marshal(), signer.public_key().marshal()) {
        return (nil, errors::new("ssh: signer and cert have different public key"))
    }
    when signer is {
        MultiAlgorithmSigner as s => {
            return (&MultiAlgorithmSigner_1 { AlgorithmSigner: &AlgorithmOpenSSHCertSigner { OpenSSHCertSigner: &OpenSSHCertSigner { pub: cert, signer: signer }, algorithm_signer: s }, supported_algorithms: s.algorithms() }, nil)
        }
        AlgorithmSigner as s => {
            return (&AlgorithmOpenSSHCertSigner { OpenSSHCertSigner: &OpenSSHCertSigner { pub: cert, signer: signer }, algorithm_signer: s }, nil)
        }
        _ => {
            return (&OpenSSHCertSigner { pub: cert, signer: signer }, nil)
        }
    }
}

export function (s: &OpenSSHCertSigner).sign(rand: io::Reader, data: [byte]) -> (&Signature, Error) {
    return s.signer.sign(rand, data)
}

export function (s: &OpenSSHCertSigner).public_key() -> PublicKey {
    return s.pub
}

export function (s: &AlgorithmOpenSSHCertSigner).sign_with_algorithm(rand: io::Reader, data: [byte], algorithm: string) -> (&Signature, Error) {
    return s.algorithm_signer.sign_with_algorithm(rand, data, algorithm)
}

const SOURCE_ADDRESS_CRITICAL_OPTION = "source-address"

// CertChecker does the work of verifying a certificate. Its methods
// can be plugged into ClientConfig.HostKeyCallback and
// ServerConfig.PublicKeyCallback. For the CertChecker to work,
// minimally, the IsAuthority callback should be set.
export struct CertChecker {
    export supported_critical_options: [string] `json:"SupportedCriticalOptions" xml:"SupportedCriticalOptions,xdefault"`,
    export is_user_authority: (auth: PublicKey) -> boolean `json:"IsUserAuthority" xml:"IsUserAuthority,xdefault"`,
    export is_host_authority: (auth: PublicKey, address: string) -> boolean `json:"IsHostAuthority" xml:"IsHostAuthority,xdefault"`,
    export clock: () -> time::Time `json:"Clock" xml:"Clock,xdefault"`,
    export user_key_fallback: (conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) `json:"UserKeyFallback" xml:"UserKeyFallback,xdefault"`,
    export host_key_fallback: HostKeyCallback `json:"HostKeyFallback" xml:"HostKeyFallback,xdefault"`,
    export is_revoked: (cert: &Certificate) -> boolean `json:"IsRevoked" xml:"IsRevoked,xdefault"`,
}

// CheckHostKey checks a host key certificate. This method can be
// plugged into ClientConfig.HostKeyCallback.
export function (c: &CertChecker).check_host_key(addr: string, remote: net::Addr, key: PublicKey) -> Error {
    let (cert, ok) = try_as<&Certificate>(key)
    if not ok {
        if c.host_key_fallback != nil {
            return c.host_key_fallback(addr, remote, key)
        }
        return errors::new("ssh: non-certificate host key")
    }
    if cert.cert_type != HOST_CERT {
        return fmt::errorf("ssh: certificate presented as a host key has type %d", cert.cert_type)
    }
    if c.is_host_authority == nil {
        return errors::new("ssh: cannot verify certificate, IsHostAuthority not set")
    }
    if not c.is_host_authority(cert.signature_key, addr) {
        return fmt::errorf("ssh: no authorities for hostname: %v", addr)
    }
    let (hostname, _, err) = net::split_host_port(addr)
    if err != nil {
        return err
    }
    return c.check_cert(hostname, cert)
}

// Authenticate checks a user certificate. Authenticate can be used as a value
// for ServerConfig.PublicKeyCallback. The source-address critical option is
// allowed, as it will be enforced by the server.
export function (c: &CertChecker).authenticate(conn: ConnMetadata, pub_key: PublicKey) -> (&Permissions, Error) {
    let (cert, ok) = try_as<&Certificate>(pub_key)
    if not ok {
        if c.user_key_fallback != nil {
            return c.user_key_fallback(conn, pub_key)
        }
        return (nil, errors::new("ssh: normal key pairs not accepted"))
    }
    if cert.cert_type != USER_CERT {
        return (nil, fmt::errorf("ssh: cert has type %d", cert.cert_type))
    }
    if c.is_user_authority == nil {
        return (nil, errors::new("ssh: cannot verify certificate, IsUserAuthority not set"))
    }
    if not c.is_user_authority(cert.signature_key) {
        return (nil, fmt::errorf("ssh: certificate signed by unrecognized authority"))
    }
    let mutable cc = *c
    cc.supported_critical_options = slices::clip(cc.supported_critical_options).appending(SOURCE_ADDRESS_CRITICAL_OPTION)
    {
        let err = cc.check_cert(conn.user(), cert)
        if err != nil {
            return (nil, err)
        }
    }
    return (&cert.Permissions, nil)
}

// CheckCert checks CriticalOptions, ValidPrincipals, revocation, timestamp and
// the signature of the certificate. Critical options that are not listed in
// SupportedCriticalOptions are rejected, as are an empty principal and a
// certificate with an empty ValidPrincipals.
export function (c: &CertChecker).check_cert(principal: string, cert: &Certificate) -> Error {
    if (c.is_revoked != nil) and c.is_revoked(cert) {
        return fmt::errorf("ssh: certificate serial %d revoked", cert.serial)
    }
    for (opt, _) in cert.critical_options {
        if not slices::contains(c.supported_critical_options, opt) {
            return fmt::errorf("ssh: unsupported critical option %q in certificate", opt)
        }
    }
    if principal == "" {
        return errors::new("ssh: empty principal")
    }
    if not slices::contains(cert.valid_principals, principal) {
        return fmt::errorf("ssh: principal %q not in the set of valid principals for given certificate: %q", principal, cert.valid_principals)
    }
    let mutable clock = c.clock
    if clock == nil {
        clock = time::now
    }
    let unix_now = clock().unix()
    {
        let after = (cert.valid_after as int64)
        if (after < 0) or (unix_now < (cert.valid_after as int64)) {
            return fmt::errorf("ssh: cert is not yet valid")
        }
    }
    {
        let before = (cert.valid_before as int64)
        if (cert.valid_before != (CERT_TIME_INFINITY as uint64)) and ((unix_now >= before) or (before < 0)) {
            return fmt::errorf("ssh: cert has expired")
        }
    }
    let ca_key = sk_key_without_up(cert.signature_key)
    {
        let err = ca_key.verify(cert.bytes_for_signing(), cert.signature)
        if err != nil {
            return fmt::errorf("ssh: certificate signature does not verify")
        }
    }
    return nil
}

// SignCert signs the certificate with an authority, setting the Nonce,
// SignatureKey, and Signature fields. If the authority implements the
// MultiAlgorithmSigner interface the first algorithm in the list is used. This
// is useful if you want to sign with a specific algorithm. As specified in
// [SSH-CERTS], Section 2.1.1, authority can't be a [Certificate]. An empty
// ValidPrincipals, or an empty entry in it, is rejected.
export function (mutable c: &Certificate).sign_cert(rand: io::Reader, authority: Signer) -> Error {
    if c.valid_principals.length() == 0 {
        return errors::new("ssh: certificate has no principals")
    }
    if slices::contains(c.valid_principals, "") {
        return errors::new("ssh: empty principal in certificate")
    }
    c.nonce = ([byte])::with_length(32)
    {
        let (_, err) = io::read_full(rand, c.nonce)
        if err != nil {
            return err
        }
    }
    {
        let (_, ok) = cert_key_algo_names[authority.public_key().type()]
        if ok {
            return fmt::errorf("ssh: certificates cannot be used as authority (public key type %q)", authority.public_key().type())
        }
    }
    c.signature_key = authority.public_key()
    {
        let (v, ok_1) = try_as<MultiAlgorithmSigner>(authority)
        if ok_1 {
            if v.algorithms().length() == 0 {
                return errors::new("the provided authority has no signature algorithm")
            }
            let (sig, err_1) = v.sign_with_algorithm(rand, c.bytes_for_signing(), v.algorithms()[0])
            if err_1 != nil {
                return err_1
            }
            c.signature = sig
            return nil
        } else {
            {
                let (v_1, ok_2) = try_as<AlgorithmSigner>(authority)
                if ok_2 and (v_1.public_key().type() == KEY_ALGO_RSA) {
                    let (sig_1, err_2) = v_1.sign_with_algorithm(rand, c.bytes_for_signing(), KEY_ALGO_RSASHA512)
                    if err_2 != nil {
                        return err_2
                    }
                    c.signature = sig_1
                    return nil
                }
            }
        }
    }
    let (sig_2, err_3) = authority.sign(rand, c.bytes_for_signing())
    if err_3 != nil {
        return err_3
    }
    c.signature = sig_2
    return nil
}

// certKeyAlgoNames is a mapping from known certificate algorithm names to the
// corresponding public key signature algorithm.
//
// This map must be kept in sync with the one in agent/client.go.
let cert_key_algo_names = ({string: string}) { CERT_ALGO_RS_AV01: KEY_ALGO_RSA, CERT_ALGO_RSASHA256V01: KEY_ALGO_RSASHA256, CERT_ALGO_RSASHA512V01: KEY_ALGO_RSASHA512, CERT_ALGO_ECDSA256V01: KEY_ALGO_ECDSA256, CERT_ALGO_ECDSA384V01: KEY_ALGO_ECDSA384, CERT_ALGO_ECDSA521V01: KEY_ALGO_ECDSA521, CERT_ALGO_SKECDSA256V01: KEY_ALGO_SKECDSA256, CERT_ALGO_ED25519V01: KEY_ALGO_ED25519, CERT_ALGO_SKED25519V01: KEY_ALGO_SKED25519, CERT_ALGO_MLDSA44V01_GO: KEY_ALGO_MLDSA44, CERT_ALGO_MLDSA65V01_GO: KEY_ALGO_MLDSA65, CERT_ALGO_MLDSA87V01_GO: KEY_ALGO_MLDSA87, CERT_ALGO_MLDSA44_ED25519: KEY_ALGO_MLDSA44_ED25519 }

// underlyingAlgo returns the signature algorithm associated with algo (which is
// an advertised or negotiated public key or host key algorithm). These are
// usually the same, except for certificate algorithms.
function underlying_algo(algo: string) -> string {
    {
        let (a, ok) = cert_key_algo_names[algo]
        if ok {
            return a
        }
    }
    return algo
}

// certificateAlgo returns the certificate algorithms that uses the provided
// underlying signature algorithm.
function certificate_algo(algo: string) -> (string, boolean) {
    for (cert_name, algo_name) in cert_key_algo_names {
        if algo_name == algo {
            return (cert_name, true)
        }
    }
    return ("", false)
}

function (cert: &Certificate).bytes_for_signing() -> [byte] {
    let mutable c2 = *cert
    c2.signature = nil
    let out = c2.marshal()
    return out[..<out.length() - 4]
}

// Marshal serializes c into OpenSSH's wire format. It is part of the
// PublicKey interface.
export function (c: &Certificate).marshal() -> [byte] {
    let mutable generic = GenericCertData { serial: c.serial, cert_type: c.cert_type, key_id: c.key_id, valid_principals: marshal_string_list(c.valid_principals), valid_after: (c.valid_after as uint64), valid_before: (c.valid_before as uint64), critical_options: marshal_tuples(c.critical_options), extensions: marshal_tuples(c.extensions), reserved: c.reserved, signature_key: c.signature_key.marshal() }
    if c.signature != nil {
        generic.signature = marshal(c.signature)
    }
    let generic_bytes = marshal(&generic)
    let mutable key_bytes = c.key.marshal()
    (_, key_bytes, _) = parse_string(key_bytes)
    let prefix = marshal(&struct { export name: string `json:"Name" xml:"Name,xdefault"`, export nonce: [byte] `json:"Nonce" xml:"Nonce,xdefault"`, export key: [byte] `ssh:"rest" json:"Key" xml:"Key,xdefault"` } { name: c.type(), nonce: c.nonce, key: key_bytes })
    let mutable result = ([byte])::with_capacity(prefix.length() + generic_bytes.length())
    result = result.extend(prefix)
    result = result.extend(generic_bytes)
    return result
}

// Type returns the certificate algorithm name. It is part of the PublicKey interface.
export function (c: &Certificate).type() -> string {
    let (cert_name, ok) = certificate_algo(c.key.type())
    if not ok {
        panic("unknown certificate type for key type " + c.key.type())
    }
    return cert_name
}

// Verify verifies a signature against the certificate's public
// key. It is part of the PublicKey interface.
export function (c: &Certificate).verify(data: [byte], sig: &Signature) -> Error {
    return c.key.verify(data, sig)
}

function parse_signature_body(mutable in: [byte]) -> (&Signature, [byte], boolean) {
    let mutable out: &Signature = nil
    _ = out
    let mutable ok: boolean = false
    _ = ok
    let (format, _tmp, _tmp_1) = parse_string(in)
    in = _tmp
    ok = _tmp_1
    if not ok {
        return (out, nil, ok)
    }
    out = &Signature { format: (format as string) }
    {
        (out.blob, in, ok) = parse_string(in)
        if not ok {
            return (out, nil, ok)
        }
    }
    when out.format is {
        KEY_ALGO_SKECDSA256 | CERT_ALGO_SKECDSA256V01 | KEY_ALGO_SKED25519 | CERT_ALGO_SKED25519V01 => {
            out.rest = in
            return (out, nil, ok)
        }
    }
    return (out, in, ok)
}

function parse_signature(in: [byte]) -> (&Signature, [byte], boolean) {
    let mutable out: &Signature = nil
    _ = out
    let mutable rest: [byte] = nil
    _ = rest
    let mutable ok: boolean = false
    _ = ok
    let (sig_bytes, _tmp, _tmp_1) = parse_string(in)
    rest = _tmp
    ok = _tmp_1
    if not ok {
        return (out, rest, ok)
    }
    let (_tmp_2, trailing, _tmp_3) = parse_signature_body(sig_bytes)
    out = _tmp_2
    ok = _tmp_3
    if not ok or (trailing.length() > 0) {
        return (nil, nil, false)
    }
    return (out, rest, ok)
}
