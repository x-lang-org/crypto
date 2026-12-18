// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build aix || darwin || dragonfly || freebsd || linux || netbsd || openbsd || plan9 || solaris

module test

import bytes
import crypto.rand
import encoding.base64
import fmt
import net
import os
import os.exec
import os.user
import path.filepath
import testing
import "golang.org/x/crypto/internal/testenv"
import "golang.org/x/crypto/ssh"
import "golang.org/x/crypto/ssh/testdata"

// loopbackConnection creates two halves of a connected net.TCPConn on
// the loopback interface. It is used for connecting the Go SSH client
// with sshd running in inetd mode. The macOS sshd terminates the
// session if the peer address is not an IP address.
function loopback_connection() -> (&net::TCPConn, &net::TCPConn, Error) {
    let (listener, mutable err) = net::listen("tcp", "127.0.0.1:0")
    if err != nil {
        return (nil, nil, err)
    }
    defer listener.close()
    let (c1, _tmp) = net::dial("tcp", listener.addr().string())
    err = _tmp
    if err != nil {
        return (nil, nil, err)
    }
    let (c2, _tmp_1) = listener.accept()
    err = _tmp_1
    if err != nil {
        c1.close()
        return (nil, nil, err)
    }
    return (assert_as<&net::TCPConn>(c1), assert_as<&net::TCPConn>(c2), nil)
}

export function (s: &Server).try_dial(config: &ssh::ClientConfig) -> (&ssh::Client, Error) {
    return s.try_dial_with_addr(config, "")
}

// addr is the user specified host:port. While we don't actually dial it,
// we need to know this for host key matching
export function (mutable s: &Server).try_dial_with_addr(config: &ssh::ClientConfig, addr: string) -> (&ssh::Client, Error) {
    let mutable client: &ssh::Client = nil
    let mutable err: Error = nil
    function() {
        let (sshd, _tmp) = exec::look_path("sshd")
        err = _tmp
        if err != nil {
            s.t.skipf("skipping test: %v", err)
        }
        let (c1, c2, _tmp_1) = loopback_connection()
        err = _tmp_1
        if err != nil {
            s.t.fatalf("loopbackConnection: %v", err)
        }
        defer function() {
            c2.close()
            if client == nil {
                c1.close()
            }
        }()
        let (f, _tmp_2) = c2.file()
        err = _tmp_2
        if err != nil {
            s.t.fatalf("TCPConn.File: %v", err)
        }
        defer f.close()
        let mutable cmd = testenv::command(s.t, sshd, "-f", s.configfile, "-i", "-e")
        cmd.stdin = f
        cmd.stdout = f
        cmd.stderr = &bytes::Buffer {}
        if s.sshd_test_pw_so != "" {
            if s.test_user == "" {
                s.t.fatal("user missing from sshd_test_pw.so config")
            }
            if s.test_passwd == "" {
                s.t.fatal("password missing from sshd_test_pw.so config")
            }
            cmd.env = os::environ().appending_all([fmt::sprintf("LD_PRELOAD=%s", s.sshd_test_pw_so), fmt::sprintf("TEST_USER=%s", s.test_user), fmt::sprintf("TEST_PASSWD=%s", s.test_passwd)])
        }
        {
            let mutable err_1 = cmd.start()
            if err_1 != nil {
                s.t.fatalf("s.cmd.Start: %v", err_1)
            }
        }
        s.last_dial_conn = c1
        s.t.cleanup(function() {
            cmd.process.signal(os::interrupt)
            cmd.wait()
            if s.t.failed() or testing::verbose() {
                s.t.logf("sshd:\n%s", cmd.stderr)
            }
        })
        let (conn, chans, reqs, _tmp_3) = ssh::new_client_conn(c1, addr, config)
        err = _tmp_3
        if err != nil {
            (client, err) = (nil, err)
            return
        }
        (client, err) = (ssh::new_client(conn, chans, reqs), nil)
        return
    }()
    return (client, err)
}

export function (s: &Server).dial(config: &ssh::ClientConfig) -> &ssh::Client {
    let (conn, err) = s.try_dial(config)
    if err != nil {
        s.t.fatalf("ssh.Client: %v", err)
    }
    return conn
}

// generate random password
function random_password() -> (string, Error) {
    let b = ([byte])::with_length(12)
    let (_, err) = rand::read(b)
    if err != nil {
        return ("", err)
    }
    return (base64::raw_url_encoding.encode_to_string(b), nil)
}

// setTestPassword is used for setting user and password data for sshd_test_pw.so
// This function also checks that ./sshd_test_pw.so exists and if not calls s.t.Skip()
function (mutable s: &Server).set_test_password(user_1: string, passwd: string) -> Error {
    let (wd, _) = os::getwd()
    let wrapper = filepath::join(wd, "sshd_test_pw.so")
    {
        let (_, err) = os::stat(wrapper)
        if err != nil {
            s.t.skip(fmt::errorf("sshd_test_pw.so is not available"))
            return err
        }
    }
    s.sshd_test_pw_so = wrapper
    s.test_user = user_1
    s.test_passwd = passwd
    return nil
}

// newServer returns a new mock ssh server.
function new_server(t: &testing::T) -> &Server {
    return new_server_for_config(t, "default", ({string: string})::new())
}

// newServerForConfig returns a new mock ssh server.
function new_server_for_config(t: &testing::T, config: string, mutable config_vars: {string: string}) -> &Server {
    if testing::short() {
        t.skip("skipping test due to -short")
    }
    let (u, mutable err) = user::current()
    if err != nil {
        t.fatalf("user.Current: %v", err)
    }
    let mutable uname = u.name
    if uname == "" {
        uname = u.username
    }
    if uname == "root" {
        t.skip("skipping test because current user is root")
    }
    let (dir, _tmp) = os::mkdir_temp("", "sshtest")
    err = _tmp
    if err != nil {
        t.fatal(err)
    }
    let (f, _tmp_1) = os::create(filepath::join(dir, "sshd_config"))
    err = _tmp_1
    if err != nil {
        t.fatal(err)
    }
    {
        let (_, ok) = config_tmpl[config]
        if ok == false {
            t.fatal(fmt::errorf("Invalid server config '%s'", config))
        }
    }
    config_vars["Dir"] = dir
    err = config_tmpl[config].execute(f, config_vars)
    if err != nil {
        t.fatal(err)
    }
    f.close()
    write_file(filepath::join(dir, "banner"), ("Server Banner" as [byte]))
    for (k, v) in testdata::pem_bytes {
        let filename = "id_" + k
        write_file(filepath::join(dir, filename), v)
        write_file(filepath::join(dir, filename + ".pub"), ssh::marshal_authorized_key(test_public_keys[k]))
    }
    for (k_1, v_1) in testdata::ssh_certificates {
        let filename_1 = "id_" + k_1 + "-cert.pub"
        write_file(filepath::join(dir, filename_1), v_1)
    }
    let authkeys: bytes::Buffer = bytes::Buffer {}
    for (k_2, _) in testdata::pem_bytes {
        authkeys.write(ssh::marshal_authorized_key(test_public_keys[k_2]))
    }
    write_file(filepath::join(dir, "authorized_keys"), authkeys.bytes())
    t.cleanup(function() {
        {
            let err_1 = os::remove_all(dir)
            if err_1 != nil {
                t.error(err_1)
            }
        }
    })
    return &Server { t: t, configfile: f.name() }
}

function new_temp_socket(t: &testing::T) -> (string, () -> unit) {
    let (dir, err) = os::mkdir_temp("", "socket")
    if err != nil {
        t.fatal(err)
    }
    let defer_func = function() {
        os::remove_all(dir)
    }
    let addr = filepath::join(dir, "sock")
    return (addr, defer_func)
}
