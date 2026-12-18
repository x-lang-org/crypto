// Copyright 2023 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module test

import bytes
import fmt
import net
import os
import os.exec
import path.filepath
import runtime
import testing
import time
import "golang.org/x/crypto/internal/testenv"
import "golang.org/x/crypto/ssh"
import "golang.org/x/crypto/ssh/testdata"

function ssh_client(t: &testing::T) -> string {
    if testing::short() {
        t.skip("Skipping test that executes OpenSSH in -short mode")
    }
    let mutable ssh_cli = os::getenv("SSH_CLI_PATH")
    if ssh_cli == "" {
        ssh_cli = "ssh"
    }
    let mutable err: Error = nil
    (ssh_cli, err) = exec::look_path(ssh_cli)
    if err != nil {
        t.skipf("Can't find an ssh(1) client to test against: %v", err)
    }
    return ssh_cli
}

// setupSSHCLIKeys writes the provided key files to a temporary directory and
// returns the path to the private key.
function setup_sshcli_keys(t: &testing::T, key_files: {string: [byte]}, priv_key_name: string) -> string {
    let tmp_dir = t.temp_dir()
    for (fn, content) in key_files {
        {
            let err = os::write_file(filepath::join(tmp_dir, fn), content, 0600)
            if err != nil {
                t.fatalf("WriteFile(%q): %v", fn, err)
            }
        }
    }
    return filepath::join(tmp_dir, priv_key_name)
}

export function test_sshcli_auth(t: &testing::T) {
    if runtime::GOOS == "windows" {
        t.skipf("always fails on Windows, see #64403")
    }
    let ssh_cli = ssh_client(t)
    let key_files = ({string: [byte]}) { "rsa": testdata::pem_bytes["rsa"], "rsa.pub": ssh::marshal_authorized_key(test_public_keys["rsa"]), "rsa-cert.pub": testdata::ssh_certificates["rsa-user-testcertificate"] }
    let key_priv_path = setup_sshcli_keys(t, key_files, "rsa")
    let cert_checker = ssh::CertChecker { is_user_authority: function(k: ssh::PublicKey) -> boolean {
        return bytes::equal(k.marshal(), test_public_keys["ca"].marshal())
    }, user_key_fallback: function(conn: ssh::ConnMetadata, key: ssh::PublicKey) -> (&ssh::Permissions, Error) {
        if (conn.user() == "testpubkey") and bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
            return (nil, nil)
        }
        return (nil, fmt::errorf("pubkey for %q not acceptable", conn.user()))
    } }
    let config = &ssh::ServerConfig { public_key_callback: cert_checker.authenticate }
    config.add_host_key(test_signers["rsa"])
    let (server, mutable err) = new_test_server(config)
    if err != nil {
        t.fatalf("unable to start test server: %v", err)
    }
    defer server.close()
    let (port, _tmp) = server.port()
    err = _tmp
    if err != nil {
        t.fatalf("unable to get server port: %v", err)
    }
    let mutable cmd = testenv::command(t, ssh_cli, "-F", "none", "-vvv", "-i", key_priv_path, "-o", "StrictHostKeyChecking=no", "-o", "IdentityAgent=none", "-p", port, "testpubkey@127.0.0.1", "true")
    let (mutable out, _tmp_1) = cmd.combined_output()
    err = _tmp_1
    if err != nil {
        t.fatalf("public key authentication failed, error: %v, command output %q", err, (out as string))
    }
    cmd = testenv::command(t, ssh_cli, "-F", "none", "-vvv", "-i", key_priv_path, "-o", "StrictHostKeyChecking=no", "-o", "IdentityAgent=none", "-p", port, "testcertificate@127.0.0.1", "true")
    (out, err) = cmd.combined_output()
    if err != nil {
        t.fatalf("user certificate authentication failed, error: %v, command output %q", err, (out as string))
    }
}

export function test_sshcli_key_exchanges(t: &testing::T) {
    if runtime::GOOS == "windows" {
        t.skipf("always fails on Windows, see #64403")
    }
    let ssh_cli = ssh_client(t)
    let key_files = ({string: [byte]}) { "rsa": testdata::pem_bytes["rsa"], "rsa.pub": ssh::marshal_authorized_key(test_public_keys["rsa"]) }
    let key_priv_path = setup_sshcli_keys(t, key_files, "rsa")
    let key_exchanges = ssh::supported_algorithms().key_exchanges.extend(ssh::insecure_algorithms().key_exchanges)
    for kex in key_exchanges {
        t.run(kex, function(t_1: &testing::T) {
            let mutable cmd = testenv::command(t_1, ssh_cli, "-F", "none", "-Q", "kex")
            let (mutable out, mutable err) = cmd.combined_output()
            if err != nil {
                t_1.fatalf("%s failed to check if the KEX is supported, error: %v, command output %q", kex, err, (out as string))
            }
            if not bytes::contains(out, (kex as [byte])) {
                t_1.skipf("KEX %q is not supported in the installed ssh CLI", kex)
            }
            let config = &ssh::ServerConfig { Config: ssh::Config { key_exchanges: ([string]) { kex } }, public_key_callback: function(conn: ssh::ConnMetadata, key: ssh::PublicKey) -> (&ssh::Permissions, Error) {
                if (conn.user() == "testpubkey") and bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
                    return (nil, nil)
                }
                return (nil, fmt::errorf("pubkey for %q not acceptable", conn.user()))
            } }
            config.add_host_key(test_signers["rsa"])
            let (server, _tmp) = new_test_server(config)
            err = _tmp
            if err != nil {
                t_1.fatalf("unable to start test server: %v", err)
            }
            defer server.close()
            let (port, _tmp_1) = server.port()
            err = _tmp_1
            if err != nil {
                t_1.fatalf("unable to get server port: %v", err)
            }
            cmd = testenv::command(t_1, ssh_cli, "-F", "none", "-vvv", "-i", key_priv_path, "-o", "StrictHostKeyChecking=no", "-o", "IdentityAgent=none", "-o", fmt::sprintf("KexAlgorithms=%s", kex), "-p", port, "testpubkey@127.0.0.1", "true")
            (out, err) = cmd.combined_output()
            if err != nil {
                t_1.fatalf("%s failed, error: %v, command output %q", kex, err, (out as string))
            }
        })
    }
}

export function test_sshcli_control_client_conn(t: &testing::T) {
    if runtime::GOOS == "windows" {
        t.skipf("always fails on Windows, see #64403")
    }
    let ssh_cli = ssh_client(t)
    let key_files = ({string: [byte]}) { "rsa": testdata::pem_bytes["rsa"], "rsa.pub": ssh::marshal_authorized_key(test_public_keys["rsa"]) }
    let key_priv_path = setup_sshcli_keys(t, key_files, "rsa")
    let config = &ssh::ServerConfig { public_key_callback: function(conn: ssh::ConnMetadata, key: ssh::PublicKey) -> (&ssh::Permissions, Error) {
        if (conn.user() == "testcontrolproxy") and bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
            return (nil, nil)
        }
        return (nil, fmt::errorf("pubkey for %q not acceptable", conn.user()))
    } }
    config.add_host_key(test_signers["rsa"])
    let (server, mutable err) = new_test_server(config)
    if err != nil {
        t.fatalf("unable to start test server: %v", err)
    }
    defer server.close()
    let (port, _tmp) = server.port()
    err = _tmp
    if err != nil {
        t.fatalf("unable to get server port: %v", err)
    }
    let (dir, _tmp_1) = os::mkdir_temp("", "controlSocket")
    err = _tmp_1
    if err != nil {
        t.fatalf("unable to create temp dir for control socket: %v", err)
    }
    defer os::remove_all(dir)
    let cs_path = filepath::join(dir, "c")
    let mutable cmd = testenv::command(t, ssh_cli, "-F", "none", "-vvv", "-i", key_priv_path, "-o", "StrictHostKeyChecking=no", "-o", "IdentityAgent=none", "-p", port, "-o", "ControlPath=" + cs_path, "-o", "ControlMaster=yes", "-N", "testcontrolproxy@127.0.0.1")
    let output: bytes::Buffer = bytes::Buffer {}
    cmd.stdout = &output
    cmd.stderr = &output
    {
        let mutable err_1 = cmd.start()
        if err_1 != nil {
            t.fatalf("control socket master start failed, error: %v", err_1)
        }
    }
    defer function() {
        cmd.process.kill()
        cmd.wait()
        if t.failed() {
            t.logf("OpenSSH output:\n\n%s", cmd.stdout)
        }
    }()
    for i in 0..<10 {
        {
            let (_, mutable err_2) = os::stat(cs_path)
            if err_2 == nil {
                break
            } else if not os::is_not_exist(err_2) {
                t.fatalf("unable to stat control socket: %v", err_2)
            }
        }
        time::sleep((1 << i) * 5 * time::MILLISECOND)
    }
    let (conn_1, _tmp_2) = net::dial("unix", cs_path)
    err = _tmp_2
    if err != nil {
        t.fatalf("unable to open control socket: %v", err)
    }
    defer conn_1.close()
    let (cc, chans, reqs, _tmp_3) = ssh::new_control_client_conn(conn_1)
    err = _tmp_3
    if err != nil {
        t.fatalf("unable to create client: %v", err)
    }
    let client = ssh::new_client(cc, chans, reqs)
    defer client.close()
    let (session, _tmp_4) = client.new_session()
    err = _tmp_4
    if err != nil {
        t.fatalf("unable to create session: %v", err)
    }
    defer session.close()
    let (out, _tmp_5) = session.combined_output("true")
    err = _tmp_5
    if err != nil {
        t.fatalf("command execution failed, error: %v, command output %q", err, (out as string))
    }
}

export function test_sshclicbc_et_m(t: &testing::T) {
    if runtime::GOOS == "windows" {
        t.skipf("always fails on Windows, see #64403")
    }
    let ssh_cli = ssh_client(t)
    let key_files = ({string: [byte]}) { "rsa": testdata::pem_bytes["rsa"], "rsa.pub": ssh::marshal_authorized_key(test_public_keys["rsa"]) }
    let key_priv_path = setup_sshcli_keys(t, key_files, "rsa")
    for cipher in ([string]) { ssh::INSECURE_CIPHER_AES128_CBC, ssh::INSECURE_CIPHER_TRIPLE_DESCBC } {
        for mac in ([string]) { ssh::HMACSHA256_ETM, ssh::HMACSHA512_ETM } {
            t.run(cipher + "," + mac, function(t_1: &testing::T) {
                let mutable cmd = testenv::command(t_1, ssh_cli, "-F", "none", "-Q", "cipher")
                let (mutable out, mutable err) = cmd.combined_output()
                if err != nil {
                    t_1.fatalf("failed to check if the cipher is supported, error: %v, command output %q", err, (out as string))
                }
                if not bytes::contains(out, (cipher as [byte])) {
                    t_1.skipf("cipher %q is not supported in the installed ssh CLI", cipher)
                }
                let config = &ssh::ServerConfig { Config: ssh::Config { ciphers: ([string]) { cipher }, ma_cs: ([string]) { mac } }, public_key_callback: function(conn: ssh::ConnMetadata, key: ssh::PublicKey) -> (&ssh::Permissions, Error) {
                    if (conn.user() == "testpubkey") and bytes::equal(key.marshal(), test_public_keys["rsa"].marshal()) {
                        return (nil, nil)
                    }
                    return (nil, fmt::errorf("pubkey for %q not acceptable", conn.user()))
                } }
                config.add_host_key(test_signers["rsa"])
                let (server, _tmp) = new_test_server(config)
                err = _tmp
                if err != nil {
                    t_1.fatalf("unable to start test server: %v", err)
                }
                defer server.close()
                let (port, _tmp_1) = server.port()
                err = _tmp_1
                if err != nil {
                    t_1.fatalf("unable to get server port: %v", err)
                }
                cmd = testenv::command(t_1, ssh_cli, "-F", "none", "-vvv", "-i", key_priv_path, "-o", "StrictHostKeyChecking=no", "-o", "IdentityAgent=none", "-c", cipher, "-m", mac, "-p", port, "testpubkey@127.0.0.1", "true")
                (out, err) = cmd.combined_output()
                if err != nil {
                    t_1.fatalf("connection failed, error: %v, command output %q", err, (out as string))
                }
            })
        }
    }
}
