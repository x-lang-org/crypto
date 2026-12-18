// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

module test

import bytes
import testing
import "golang.org/x/crypto/ssh"
import "golang.org/x/crypto/ssh/agent"

export function test_agent_forward(t: &testing::T) {
    let server = new_server(t)
    let conn = server.dial(client_config())
    defer conn.close()
    let keyring = agent::new_keyring()
    {
        let mutable err = keyring.add(agent::AddedKey { private_key: test_private_keys["ecdsa"] })
        if err != nil {
            t.fatalf("Error adding key: %s", err)
        }
    }
    {
        let mutable err_1 = keyring.add(agent::AddedKey { private_key: test_private_keys["ecdsa"], lifetime_secs: 3600 })
        if err_1 != nil {
            t.fatalf("Error adding key with constraints: %s", err_1)
        }
    }
    let pub = test_public_keys["ecdsa"]
    let (sess, mutable err_2) = conn.new_session()
    if err_2 != nil {
        t.fatalf("NewSession: %v", err_2)
    }
    {
        let mutable err_3 = agent::request_agent_forwarding(sess)
        if err_3 != nil {
            t.fatalf("RequestAgentForwarding: %v", err_3)
        }
    }
    {
        let mutable err_4 = agent::forward_to_agent(conn, keyring)
        if err_4 != nil {
            t.fatalf("SetupForwardKeyring: %v", err_4)
        }
    }
    let (out, _tmp) = sess.combined_output("ssh-add -L")
    err_2 = _tmp
    if err_2 != nil {
        t.fatalf("running ssh-add: %v, out %s", err_2, out)
    }
    let (key, _, _, _, _tmp_1) = ssh::parse_authorized_key(out)
    err_2 = _tmp_1
    if err_2 != nil {
        t.fatalf("ParseAuthorizedKey(%q): %v", out, err_2)
    }
    if not bytes::equal(key.marshal(), pub.marshal()) {
        t.fatalf("got key %s, want %s", ssh::marshal_authorized_key(key), ssh::marshal_authorized_key(pub))
    }
}
