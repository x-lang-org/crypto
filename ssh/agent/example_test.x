// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module agent_test

import log
import net
import os
import "golang.org/x/crypto/ssh"
import "golang.org/x/crypto/ssh/agent"

export function example_new_client() {
    let socket = os::getenv("SSH_AUTH_SOCK")
    let (conn, mutable err) = net::dial("unix", socket)
    if err != nil {
        log::fatalf("Failed to open SSH_AUTH_SOCK: %v", err)
    }
    let agent_client = agent::new_client(conn)
    let config = &ssh::ClientConfig { user: "gopher", auth: ([ssh::AuthMethod]) { ssh::public_keys_callback(agent_client.signers) }, host_key_callback: ssh::insecure_ignore_host_key() }
    let (sshc, _tmp) = ssh::dial("tcp", "localhost:22", config)
    err = _tmp
    if err != nil {
        log::fatal(err)
    }
    sshc.close()
}
