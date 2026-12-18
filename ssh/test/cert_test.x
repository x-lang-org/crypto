// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

module test

import bytes
import crypto.rand
import testing
import "golang.org/x/crypto/ssh"

// Test both logging in with a cert, and also that the certificate presented by an OpenSSH host can be validated correctly
export function test_cert_login(t: &testing::T) {
    let s = new_server(t)
    let client_key = test_signers["ed25519"]
    let ca_auth_key = test_signers["ecdsa"]
    let cert = &ssh::Certificate { key: client_key.public_key(), valid_principals: ([string]) { username() }, cert_type: ssh::USER_CERT, valid_before: ssh::CERT_TIME_INFINITY }
    {
        let err = cert.sign_cert(rand::reader, ca_auth_key)
        if err != nil {
            t.fatalf("SetSignature: %v", err)
        }
    }
    let (cert_signer, err_1) = ssh::new_cert_signer(cert, client_key)
    if err_1 != nil {
        t.fatalf("NewCertSigner: %v", err_1)
    }
    let mutable conf = &ssh::ClientConfig { user: username(), host_key_callback: (&ssh::CertChecker { is_host_authority: function(pk: ssh::PublicKey, addr: string) -> boolean {
        return bytes::equal(pk.marshal(), test_public_keys["ca"].marshal())
    } }).check_host_key }
    conf.auth = conf.auth.appending(ssh::public_keys(cert_signer))
    for test in ([struct { addr: string, succeed: boolean }]) { struct { addr: string, succeed: boolean } { addr: "host.example.com:22", succeed: true }, struct { addr: string, succeed: boolean } { addr: "host.example.com:10000", succeed: true }, struct { addr: string, succeed: boolean } { addr: "host.example.com", succeed: false }, struct { addr: string, succeed: boolean } { addr: "host.ex4mple.com:22", succeed: false } } {
        let (client, err_2) = s.try_dial_with_addr(conf, test.addr)
        if err_2 == nil {
            client.close()
        }
        if test.succeed {
            if err_2 != nil {
                t.fatalf("TryDialWithAddr: %v", err_2)
            }
        } else {
            if err_2 == nil {
                t.fatalf("TryDialWithAddr, unexpected success")
            }
        }
    }
}
