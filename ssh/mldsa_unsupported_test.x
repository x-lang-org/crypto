// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build !go1.27 || fips140v1.0

module ssh

import errors
import io
import net
import slices
import strings
import testing
import "golang.org/x/crypto/ssh/testdata"

// The public key sizes, from [SSH-MLDSA], Section 3, and [SSH-COMPOSITE-SIGS],
// Section 4.1.1.1, spelled out because crypto/mldsa is not available in this
// build.
let mldsa_public_key_sizes = ({string: integer}) { KEY_ALGO_MLDSA44: 1312, KEY_ALGO_MLDSA65: 1952, KEY_ALGO_MLDSA87: 2592, KEY_ALGO_MLDSA44_ED25519: 1344 }

export function test_mldsa_unsupported(t: &testing::T) {
    if (mldsa_key_algos.length() != 0) or (mldsa_cert_algos.length() != 0) {
        t.errorf("mldsaKeyAlgos = %v, mldsaCertAlgos = %v, want empty", mldsa_key_algos, mldsa_cert_algos)
    }
    let supported = supported_algorithms()
    let insecure = insecure_algorithms()
    for (algo, _) in mldsa_public_key_sizes {
        t.run(algo, function(t_1: &testing::T) {
            let (cert_algo, ok) = certificate_algo(algo)
            if not ok {
                t_1.fatalf("no certificate algorithm for %s", algo)
            }
            for tt in ([struct { name: string, algos: [string] }]) { struct { name: string, algos: [string] } { name: "SupportedAlgorithms.HostKeys", algos: supported.host_keys }, struct { name: string, algos: [string] } { name: "SupportedAlgorithms.PublicKeyAuths", algos: supported.public_key_auths }, struct { name: string, algos: [string] } { name: "InsecureAlgorithms.HostKeys", algos: insecure.host_keys }, struct { name: string, algos: [string] } { name: "InsecureAlgorithms.PublicKeyAuths", algos: insecure.public_key_auths }, struct { name: string, algos: [string] } { name: "defaultHostKeyAlgos", algos: default_host_key_algos }, struct { name: string, algos: [string] } { name: "defaultPubKeyAuthAlgos", algos: default_pub_key_auth_algos } } {
                for a in ([string]) { algo, cert_algo } {
                    if slices::contains(tt.algos, a) {
                        t_1.errorf("%s contains %s, but this build can't use it", tt.name, a)
                    }
                }
            }
            let key_bytes = ([byte])::with_length(mldsa_public_key_sizes[algo])
            let blob = marshal(struct { export name: string `json:"Name" xml:"Name,xdefault"`, export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"` } { name: algo, key_bytes: key_bytes })
            {
                let (_, mutable err) = parse_public_key(blob)
                if not errors::is(err, errors::err_unsupported) {
                    t_1.errorf("ParsePublicKey: got %v, want %v", err, errors::err_unsupported)
                }
            }
            let cert_blob = marshal(struct { export name: string `json:"Name" xml:"Name,xdefault"`, export nonce: [byte] `json:"Nonce" xml:"Nonce,xdefault"`, export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"` } { name: cert_algo, nonce: ([byte])::with_length(32), key_bytes: key_bytes })
            {
                let (_, mutable err_1) = parse_public_key(cert_blob)
                if not errors::is(err_1, errors::err_unsupported) {
                    t_1.errorf("ParsePublicKey(certificate): got %v, want %v", err_1, errors::err_unsupported)
                }
            }
            let (c1, c2, mutable err_2) = net_pipe()
            if err_2 != nil {
                t_1.fatalf("netPipe: %v", err_2)
            }
            defer c1.close()
            defer c2.close()
            let conf = &ServerConfig { public_key_auth_algorithms: ([string]) { algo }, public_key_callback: function(_: ConnMetadata, _: PublicKey) -> (&Permissions, Error) {
                return (nil, nil)
            } }
            conf.add_host_key(test_signers["ed25519"])
            {
                let (_, _, _, mutable err_3) = new_server_conn(c1, conf)
                if (err_3 == nil) or not strings::contains(err_3.error(), "no supported public key authentication algorithms") {
                    t_1.errorf("NewServerConn: got %v, want a no supported algorithms error", err_3)
                }
            }
            let server_conf = &ServerConfig { no_client_auth: true }
            server_conf.add_host_key((algo as UnparsableHostKey))
            server_conf.add_host_key(test_signers["ed25519"])
            for tt_1 in ([struct { host_key_algos: [string], want_err: string }]) { struct { host_key_algos: [string], want_err: string } { host_key_algos: ([string]) { cert_algo, algo }, want_err: "no supported host key algorithms" }, struct { host_key_algos: [string], want_err: string } { host_key_algos: ([string]) { cert_algo, algo, KEY_ALGO_ED25519 }, want_err: "" } } {
                let (c1_1, c2_1, mutable err_4) = net_pipe()
                if err_4 != nil {
                    t_1.fatalf("netPipe: %v", err_4)
                }
                defer c1_1.close()
                defer c2_1.close()
                concurrently { new_server_conn(c1_1, server_conf) }
                let mutable host_key_algo: string = ""
                let (conn, _, _, _tmp) = new_client_conn(c2_1, "", &ClientConfig { host_key_callback: function(_: string, _: net::Addr, key: PublicKey) -> Error {
                    host_key_algo = key.type()
                    return nil
                }, host_key_algorithms: tt_1.host_key_algos })
                err_4 = _tmp
                if tt_1.want_err != "" {
                    if (err_4 == nil) or not strings::contains(err_4.error(), tt_1.want_err) {
                        t_1.errorf("NewClientConn with %v: got %v, want %q", tt_1.host_key_algos, err_4, tt_1.want_err)
                    }
                    continue
                }
                if err_4 != nil {
                    t_1.fatalf("NewClientConn with %v: %v", tt_1.host_key_algos, err_4)
                }
                conn.close()
                if host_key_algo != KEY_ALGO_ED25519 {
                    t_1.errorf("NewClientConn with %v: host key algorithm %s, want %s", tt_1.host_key_algos, host_key_algo, KEY_ALGO_ED25519)
                }
            }
        })
    }
}

// unparsableHostKey is a host key of an algorithm that this build can't parse,
// as presented by a server that supports it.
type UnparsableHostKey = string

export function (k: UnparsableHostKey).type() -> string {
    return (k as string)
}

export function (k: UnparsableHostKey).marshal() -> [byte] {
    return marshal(struct { export name: string `json:"Name" xml:"Name,xdefault"`, export key_bytes: [byte] `json:"KeyBytes" xml:"KeyBytes,xdefault"` } { name: (k as string), key_bytes: ([byte])::with_length(mldsa_public_key_sizes[(k as string)]) })
}

export function (k: UnparsableHostKey).verify(data: [byte], sig: &Signature) -> Error {
    return err_mldsa_unsupported
}

export function (k: UnparsableHostKey).public_key() -> PublicKey {
    return k
}

export function (k: UnparsableHostKey).sign(rand: io::Reader, data: [byte]) -> (&Signature, Error) {
    return (&Signature { format: (k as string), blob: ([byte]) { 0 } }, nil)
}

export function test_composite_unsupported_private_key(t: &testing::T) {
    let pk1 = OpenSSHPrivateKey { check1: 1, check2: 1, keytype: KEY_ALGO_MLDSA44_ED25519, rest: marshal(struct { export pub: [byte] `json:"Pub" xml:"Pub,xdefault"`, export priv: [byte] `json:"Priv" xml:"Priv,xdefault"`, export comment: string `json:"Comment" xml:"Comment,xdefault"` } { pub: ([byte])::with_length(mldsa_public_key_sizes[KEY_ALGO_MLDSA44_ED25519]), priv: ([byte])::with_length(64), comment: "" }) }
    let key = (PRIVATE_KEY_AUTH_MAGIC as [byte]).extend(marshal(OpenSSHEncryptedPrivateKey { cipher_name: "none", kdf_name: "none", num_keys: 1, priv_key_block: marshal(pk1) }))
    {
        let (_, err) = parse_open_ssh_private_key(key, unencrypted_open_ssh_key)
        if not errors::is(err, errors::err_unsupported) {
            t.errorf("parseOpenSSHPrivateKey: got %v, want %v", err, errors::err_unsupported)
        }
    }
}

export function test_mldsa_unsupported_key_types(t: &testing::T) {
    {
        let (_, err) = new_public_key("not a key")
        if (err == nil) or not strings::contains(err.error(), "unsupported key type") {
            t.errorf("NewPublicKey: %v", err)
        }
    }
    {
        let (_, err_1) = marshal_private_key("not a key", "comment")
        if (err_1 == nil) or not strings::contains(err_1.error(), "unsupported key type") {
            t.errorf("MarshalPrivateKey: %v", err_1)
        }
    }
}

export function test_composite_unsupported(t: &testing::T) {
    {
        let (_, err) = generate_composite_key(KEY_ALGO_MLDSA44_ED25519)
        if not errors::is(err, errors::err_unsupported) {
            t.errorf("GenerateCompositeKey: got %v, want %v", err, errors::err_unsupported)
        }
    }
    {
        let (_, err_1) = new_composite_private_key(KEY_ALGO_MLDSA44_ED25519, ([byte])::with_length(64))
        if not errors::is(err_1, errors::err_unsupported) {
            t.errorf("NewCompositePrivateKey: got %v, want %v", err_1, errors::err_unsupported)
        }
    }
    {
        let (_, err_2) = (&CompositePrivateKey {}).sign(nil, ("message" as [byte]), nil)
        if not errors::is(err_2, errors::err_unsupported) {
            t.errorf("Sign: got %v, want %v", err_2, errors::err_unsupported)
        }
    }
    {
        let (_, err_3) = new_public_key(&CompositePublicKey {})
        if not errors::is(err_3, errors::err_unsupported) {
            t.errorf("NewPublicKey: got %v, want %v", err_3, errors::err_unsupported)
        }
    }
    {
        let (_, err_4) = new_signer_from_key(&CompositePrivateKey {})
        if not errors::is(err_4, errors::err_unsupported) {
            t.errorf("NewSignerFromKey: got %v, want %v", err_4, errors::err_unsupported)
        }
    }
    {
        let (_, err_5) = marshal_private_key(&CompositePrivateKey {}, "")
        if not errors::is(err_5, errors::err_unsupported) {
            t.errorf("MarshalPrivateKey: got %v, want %v", err_5, errors::err_unsupported)
        }
    }
}

export function test_composite_unsupported_encodings(t: &testing::T) {
    let key = testdata::mldsa44_ed25519_open_ssh_key
    {
        let (_, _, _, _, err) = parse_authorized_key((key.public_key as [byte]))
        if not errors::is(err, errors::err_unsupported) {
            t.errorf("ParseAuthorizedKey: got %v, want %v", err, errors::err_unsupported)
        }
    }
    {
        let (_, _, _, _, err_1) = parse_authorized_key((("restrict " + key.public_key) as [byte]))
        if not errors::is(err_1, errors::err_unsupported) {
            t.errorf("ParseAuthorizedKey with options: got %v, want %v", err_1, errors::err_unsupported)
        }
    }
    {
        let (_, _, _, _, err_2) = parse_authorized_key((key.certificate as [byte]))
        if not errors::is(err_2, errors::err_unsupported) {
            t.errorf("ParseAuthorizedKey(certificate): got %v, want %v", err_2, errors::err_unsupported)
        }
    }
    for pem_bytes in ([string]) { key.private_key, key.encrypted_private_key } {
        {
            let (_, err_3) = parse_raw_private_key((pem_bytes as [byte]))
            if not errors::is(err_3, errors::err_unsupported) {
                t.errorf("ParseRawPrivateKey: got %v, want %v", err_3, errors::err_unsupported)
            }
        }
        {
            let (_, err_4) = parse_private_key((pem_bytes as [byte]))
            if not errors::is(err_4, errors::err_unsupported) {
                t.errorf("ParsePrivateKey: got %v, want %v", err_4, errors::err_unsupported)
            }
        }
    }
    {
        let (_, err_5) = parse_raw_private_key_with_passphrase((key.encrypted_private_key as [byte]), (key.passphrase as [byte]))
        if not errors::is(err_5, errors::err_unsupported) {
            t.errorf("ParseRawPrivateKeyWithPassphrase: got %v, want %v", err_5, errors::err_unsupported)
        }
    }
}
