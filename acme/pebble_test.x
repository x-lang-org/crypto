// Copyright 2025 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module acme_test

import bytes
import context
import crypto.ecdsa
import crypto.elliptic
import crypto.rand
import crypto.tls
import crypto.x509
import encoding.json
import encoding.pem
import errors
import flag
import fmt
import io
import log
import net
import net.http
import os
import os.exec
import path.filepath
import runtime
import strings
import sync
import sync.atomic
import testing
import time
import "golang.org/x/crypto/acme"

// pebbleModVersion is the module version used for Pebble and Pebble's
// challenge test server. It is ignored if `-pebble-local-dir` is provided.
const PEBBLE_MOD_VERSION = "v2.10.3"
// startingPort is the first port number used for binding interface
// addresses. Each call to takeNextPort() will increment a port number
// starting at this value.
const STARTING_PORT = 5555

let pebble_local_dir = flag::string_val("pebble-local-dir", "", "Local Pebble to use, instead of fetching from source")
let mutable next_port: atomic::Uint32

function init() {
    next_port.store(STARTING_PORT)
}

export function test_with_pebble(t: &testing::T) {
    if runtime::GOOS != "linux" {
        t.skip("skipping pebble tests on non-linux OS")
    }
    if testing::short() {
        t.skip("skipping pebble tests in short mode")
    }
    let tests = ([struct { name: string, chall_srv: (&Environment) -> (ChallengeServer, string), order_opts: [acme::OrderOption] }]) { struct { name: string, chall_srv: (&Environment) -> (ChallengeServer, string), order_opts: [acme::OrderOption] } { name: "TLSALPN01-Issuance", chall_srv: function(env: &Environment) -> (ChallengeServer, string) {
        let bind_addr = fmt::sprintf(":%d", env.config.tls_port)
        return (new_chall_tls_server(bind_addr), bind_addr)
    }, order_opts: ([acme::OrderOption])::with_length(0) }, struct { name: string, chall_srv: (&Environment) -> (ChallengeServer, string), order_opts: [acme::OrderOption] } { name: "HTTP01-Issuance", chall_srv: function(env_1: &Environment) -> (ChallengeServer, string) {
        let bind_addr_1 = fmt::sprintf(":%d", env_1.config.http_port)
        return (new_chall_http_server(bind_addr_1), bind_addr_1)
    }, order_opts: ([acme::OrderOption])::with_length(0) }, struct { name: string, chall_srv: (&Environment) -> (ChallengeServer, string), order_opts: [acme::OrderOption] } { name: "HTTP01-Issuance with shortlived Profile", chall_srv: function(env_2: &Environment) -> (ChallengeServer, string) {
        let bind_addr_2 = fmt::sprintf(":%d", env_2.config.http_port)
        return (new_chall_http_server(bind_addr_2), bind_addr_2)
    }, order_opts: ([acme::OrderOption]) { acme::with_order_issuance_profile(("default" as acme::ProfileName)) } } }
    for tt in tests {
        t.run(tt.name, function(t_1: &testing::T) {
            t_1.parallel()
            let env_3 = start_pebble_environment(t_1, nil)
            let (chall_srv, chall_srv_addr) = tt.chall_srv(&env_3)
            chall_srv.run()
            t_1.cleanup(function() {
                chall_srv.shutdown()
            })
            wait_for_server(t_1, chall_srv_addr)
            test_issuance(t_1, &env_3, chall_srv, tt.order_opts)
        })
    }
}

export function test_unsupported_profile_with_pebble(t: &testing::T) {
    if runtime::GOOS != "linux" {
        t.skip("skipping pebble tests on non-linux OS")
    }
    if testing::short() {
        t.skip("skipping pebble tests in short mode")
    }
    t.parallel()
    let env = start_pebble_environment(t, nil)
    let bind_addr = fmt::sprintf(":%d", env.config.http_port)
    let (chall_srv, chall_srv_addr) = (new_chall_http_server(bind_addr), bind_addr)
    chall_srv.run()
    t.cleanup(function() {
        {
            let err = chall_srv.shutdown()
            if err != nil {
                t.logf("error shutting down challenge server: %+v", err)
            }
        }
    })
    wait_for_server(t, chall_srv_addr)
    let (ctx, cancel) = context::with_timeout(context::background(), 60 * time::SECOND)
    defer cancel()
    let client = env.client
    let (acct, mutable err_1) = client.register(ctx, &acme::Account {}, acme::accept_tos)
    if err_1 != nil {
        t.fatalf("failed to register account: %v", err_1)
    }
    if acct.status != acme::STATUS_VALID {
        t.fatalf("expected new account status to be valid, got %v", acct.status)
    }
    t.logf("registered account: %s", acct.uri)
    let identifiers = ([acme::AuthzID]) { acme::AuthzID { type: "dns", value: "example.com" }, acme::AuthzID { type: "dns", value: "www.example.com" }, acme::AuthzID { type: "ip", value: "127.0.0.1" } }
    let (order, _tmp) = client.authorize_order(ctx, identifiers, acme::with_order_issuance_profile("does-not-exist"))
    err_1 = _tmp
    if err_1 == nil {
        t.fatalf("expected authorize order to return an error but got nil: identifiers = %+v; order = %+v", identifiers, order)
    }
    const WANT_ERR = "does not advertise a profile with name"
    if not strings::contains(err_1.error(), WANT_ERR) {
        t.fatalf("got error %q, want it to contain %q", err_1, WANT_ERR)
    }
}

// challengeServer abstracts over the details of running a challenge response
// server for some supported acme.Challenge type. Responses are provisioned
// during the test issuance process to be presented to the ACME server's
// validation authority.
interface ChallengeServer {
    function run()
    function shutdown() -> Error
    function supported(chal: &acme::Challenge) -> boolean
    function provision(client: &acme::Client, ident: acme::AuthzID, chal: &acme::Challenge) -> Error
}

// challTLSServer is a simple challenge response server that listens for TLS
// connections on a specific port and if they are TLS-ALPN-01 challenge
// requests, completes the handshake using the configured challenge response
// certificate for the SNI value provided.
struct ChallTLSServer {
    export &http::Server,
    mu: sync::RWMutex,
    chall_certs: {string: &tls::Certificate},
}

// https://datatracker.ietf.org/doc/html/rfc8737#section-4
const ACME_TLS_ALPN_PROTOCOL = "acme-tls/1"

function new_chall_tls_server(address: string) -> &ChallTLSServer {
    let mutable chall_server = &ChallTLSServer { Server: &http::Server { addr: address, read_timeout: 5 * time::SECOND, write_timeout: 5 * time::SECOND }, chall_certs: ({string: &tls::Certificate})::new() }
    chall_server.Server.tls_config = &tls::Config { next_protos: ([string]) { ACME_TLS_ALPN_PROTOCOL }, get_certificate: chall_server.get_certificate }
    return chall_server
}

export function (c: &ChallTLSServer).shutdown() -> Error {
    log::printf("challTLSServer: shutting down")
    let (ctx, cancel) = context::with_timeout(context::background(), 10)
    defer cancel()
    return c.Server.shutdown(ctx)
}

export function (c: &ChallTLSServer).run() {
    concurrently { function() {
        {
            let err = c.Server.listen_and_serve_tls("", "")
            if err != nil {
                if not errors::is(err, http::err_server_closed) {
                    log::printf("challTLSServer error: %v", err)
                }
            }
        }
    }() }
}

export function (c: &ChallTLSServer).supported(chal: &acme::Challenge) -> boolean {
    return chal.type == "tls-alpn-01"
}

export function (mutable c: &ChallTLSServer).provision(client: &acme::Client, ident: acme::AuthzID, chal: &acme::Challenge) -> Error {
    let (resp_cert, err) = client.tlsalpn01_challenge_cert(chal.token, ident.value)
    if err != nil {
        return fmt::errorf("challTLSServer: failed to generate challlenge response cert for %s: %w", ident.value, err)
    }
    log::printf("challTLSServer: setting challenge response certificate for %s", ident.value)
    c.mu.lock()
    defer c.mu.unlock()
    c.chall_certs[ident.value] = &resp_cert
    return nil
}

function (c: &ChallTLSServer).get_certificate(client_hello: &tls::ClientHelloInfo) -> (&tls::Certificate, Error) {
    if (client_hello.supported_protos.length() != 1) or (client_hello.supported_protos[0] != ACME_TLS_ALPN_PROTOCOL) {
        return (nil, fmt::errorf("challTLSServer: non-TLS-ALPN-01 challenge request received with SupportedProtos: %s", client_hello.supported_protos))
    }
    let mutable server_name = client_hello.server_name
    if strings::has_suffix(server_name, ".in-addr.arpa") {
        server_name = strings::trim_suffix(server_name, ".in-addr.arpa")
        let mutable parts = strings::split(server_name, ".")
        {
            let (mutable i, mutable j) = (0, parts.length() - 1)
            while i < j {
                (parts[i], parts[j]) = (parts[j], parts[i])
                (i, j) = (i + 1, j - 1)
            }
        }
        server_name = strings::join(parts, ".")
    }
    log::printf("challTLSServer: selecting certificate for request from %s for %s", client_hello.conn.remote_addr(), server_name)
    c.mu.r_lock()
    defer c.mu.r_unlock()
    let cert = c.chall_certs[server_name]
    if cert == nil {
        return (nil, fmt::errorf("challTLSServer: no challenge response certificate configured for %s", server_name))
    }
    return (cert, nil)
}

// challHTTPServer is a simple challenge response server that listens for HTTP
// connections on a specific port and if they are HTTP-01 challenge requests,
// serves the challenge response key authorization.
struct ChallHTTPServer {
    export &http::Server,
    mu: sync::RWMutex,
    chall_map: {string: string},
}

function new_chall_http_server(address: string) -> &ChallHTTPServer {
    let mutable chall_server = &ChallHTTPServer { Server: &http::Server { addr: address, read_timeout: 5 * time::SECOND, write_timeout: 5 * time::SECOND }, chall_map: ({string: string})::new() }
    chall_server.Server.handler = chall_server
    return chall_server
}

export function (c: &ChallHTTPServer).supported(chal: &acme::Challenge) -> boolean {
    return chal.type == "http-01"
}

export function (mutable c: &ChallHTTPServer).provision(client: &acme::Client, ident: acme::AuthzID, chall: &acme::Challenge) -> Error {
    let path = client.http01_challenge_path(chall.token)
    let (body, err) = client.http01_challenge_response(chall.token)
    if err != nil {
        return fmt::errorf("failed to generate HTTP-01 challenge response for %v challenge %s token %s: %w", ident, chall.uri, chall.token, err)
    }
    c.mu.lock()
    defer c.mu.unlock()
    log::printf("challHTTPServer: setting challenge response for %s", path)
    c.chall_map[path] = body
    return nil
}

export function (c: &ChallHTTPServer).serve_http(w: http::ResponseWriter, r: &http::Request) {
    log::printf("challHTTPServer: handling %s to %s from %s", r.method, r.url.path, r.remote_addr)
    if r.method != http::METHOD_GET {
        http::error_val(w, "method not allowed", http::STATUS_METHOD_NOT_ALLOWED)
        return
    }
    c.mu.r_lock()
    defer c.mu.r_unlock()
    let (response, exists) = c.chall_map[r.url.path]
    if not exists {
        http::not_found(w, r)
        return
    }
    w.header().set("Content-Type", "text/plain")
    w.write((response as [byte]))
}

export function (c: &ChallHTTPServer).shutdown() -> Error {
    log::printf("challHTTPServer: shutting down")
    let (ctx, cancel) = context::with_timeout(context::background(), 10 * time::SECOND)
    defer cancel()
    return c.Server.shutdown(ctx)
}

export function (c: &ChallHTTPServer).run() {
    concurrently { function() {
        {
            let err = c.Server.listen_and_serve()
            if err != nil {
                if not errors::is(err, http::err_server_closed) {
                    log::printf("challHTTPServer error: %v", err)
                }
            }
        }
    }() }
}

function test_issuance(t: &testing::T, env: &Environment, chall_srv: ChallengeServer, order_opts: [acme::OrderOption]) {
    t.helper()
    let (ctx, cancel) = context::with_timeout(context::background(), 60 * time::SECOND)
    defer cancel()
    let client = env.client
    let (acct, mutable err) = client.register(ctx, &acme::Account {}, acme::accept_tos)
    if err != nil {
        t.fatalf("failed to register account: %v", err)
    }
    if acct.status != acme::STATUS_VALID {
        t.fatalf("expected new account status to be valid, got %v", acct.status)
    }
    t.logf("registered account: %s", acct.uri)
    let identifiers = ([acme::AuthzID]) { acme::AuthzID { type: "dns", value: "example.com" }, acme::AuthzID { type: "dns", value: "www.example.com" }, acme::AuthzID { type: "ip", value: "127.0.0.1" } }
    let (mutable order, _tmp) = client.authorize_order(ctx, identifiers, order_opts...)
    err = _tmp
    if err != nil {
        t.fatalf("failed to create order for %v: %v", identifiers, err)
    }
    if order.status != acme::STATUS_PENDING {
        t.fatalf("expected new order status to be pending, got %v", order.status)
    }
    let order_url = order.uri
    t.logf("created order: %v", order_url)
    for authz_url in order.authz_ur_ls {
        let (authz, mutable err_1) = client.get_authorization(ctx, authz_url)
        if err_1 != nil {
            t.fatalf("failed to get order %s authorization %s: %v", order_url, authz_url, err_1)
        }
        if authz.status != acme::STATUS_PENDING {
            continue
        }
        for challenge in authz.challenges {
            if (challenge.status != acme::STATUS_PENDING) or not chall_srv.supported(challenge) {
                continue
            }
            {
                let mutable err_2 = chall_srv.provision(client, authz.identifier, challenge)
                if err_2 != nil {
                    t.fatalf("failed to provision challenge %s: %v", challenge.uri, err_2)
                }
            }
            (_, err_1) = client.accept(ctx, challenge)
            if err_1 != nil {
                t.fatalf("failed to accept order %s challenge %s: %v", order_url, challenge.uri, err_1)
            }
        }
    }
    (order, err) = client.wait_order(ctx, order.uri)
    if err != nil {
        let order_err: &acme::OrderError = nil
        if errors::as(err, &order_err) {
            t.fatalf("failed to wait for order %s: %s: %s", order_url, err, order_err.problem)
        } else {
            t.fatalf("failed to wait for order %s: %s", order_url, err)
        }
    }
    if order.status != acme::STATUS_READY {
        t.fatalf("expected order %s status to be ready, got %v", order_url, order.status)
    }
    let (cert_key, _tmp_1) = ecdsa::generate_key(elliptic::p256(), rand::reader)
    err = _tmp_1
    if err != nil {
        t.fatalf("failed to generate certificate key: %v", err)
    }
    let mutable dns_names: [string] = nil
    let mutable ip_addresses: [net::IP] = nil
    for ident in identifiers {
        when ident.type is {
            "dns" => {
                dns_names = dns_names.appending(ident.value)
            }
            "ip" => {
                ip_addresses = ip_addresses.appending(net::parse_ip(ident.value))
            }
            _ => {
                t.fatalf("unsupported identifier type: %s", ident.type)
            }
        }
    }
    let (csr_der, _tmp_2) = x509::create_certificate_request(rand::reader, &x509::CertificateRequest { dns_names: dns_names, ip_addresses: ip_addresses }, cert_key)
    err = _tmp_2
    if err != nil {
        t.fatalf("failed to create CSR: %v", err)
    }
    let (chain, _, _tmp_3) = client.create_cert_from_order(ctx, order, csr_der, true)
    err = _tmp_3
    if err != nil {
        t.fatalf("failed to finalize order %s with finalize URL %s: %v", order_url, order.finalize_url, err)
    }
    let leaf = chain[0]
    let intermediates_der = chain[1..]
    let (leaf_cert, _tmp_4) = x509::parse_certificate(leaf)
    err = _tmp_4
    if err != nil {
        t.fatalf("failed to parse order %s leaf certificate: %v", order_url, err)
    }
    let intermediates = x509::new_cert_pool()
    for (i, intermediate_der) in intermediates_der {
        let (intermediate, mutable err_3) = x509::parse_certificate(intermediate_der)
        if err_3 != nil {
            t.fatalf("failed to parse intermediate %d: %v", i, err_3)
        }
        intermediates.add_cert(intermediate)
    }
    let (roots, _tmp_5) = env.root_cert()
    err = _tmp_5
    if err != nil {
        t.fatalf("failed to get Pebble issuer root certs: %v", err)
    }
    let (paths, _tmp_6) = leaf_cert.verify(x509::VerifyOptions { intermediates: intermediates, roots: roots })
    err = _tmp_6
    if err != nil {
        t.fatalf("failed to verify order %s leaf certificate: %v", order_url, err)
    }
    t.logf("verified %d path(s) from issued leaf certificate to Pebble root CA", paths.length())
    for name in dns_names {
        {
            let mutable err_4 = leaf_cert.verify_hostname(name)
            if err_4 != nil {
                t.fatalf("failed to verify order %s leaf certificate for order DNS name %s: %v", order_url, name, err_4)
            }
        }
    }
    for ip in ip_addresses {
        {
            let mutable err_5 = leaf_cert.verify_hostname(ip.string())
            if err_5 != nil {
                t.fatalf("failed to verify order %s leaf certificate for order IP address %s: %v", order_url, ip, err_5)
            }
        }
    }
}

struct Environment {
    config: &EnvironmentConfig,
    client: &acme::Client,
}

// RootCert returns the Pebble CA's primary issuing hierarchy root certificate.
// This is generated randomly at each startup and can be used to verify
// certificate chains issued by Pebble's ACME interface. Note that this
// is separate from the static root certificate used by the Pebble ACME
// HTTPS interface.
export function (e: &Environment).root_cert() -> (&x509::CertPool, Error) {
    let root_url = fmt::sprintf("https://%s/roots/0", e.config.PebbleConfig.management_listen_address)
    let (resp, mutable err) = e.client.http_client_field.get(root_url)
    if (err != nil) or (resp.status_code != http::STATUS_OK) {
        return (nil, fmt::errorf("failed to GET Pebble root CA from %s: %v", root_url, err))
    }
    let roots = x509::new_cert_pool()
    let (root_pem, _tmp) = io::read_all(resp.body)
    err = _tmp
    if err != nil {
        return (nil, fmt::errorf("failed to parse Pebble root CA PEM: %v", err))
    }
    let (root_der_block, _) = pem::decode(root_pem)
    let (root_ca, _tmp_1) = x509::parse_certificate(root_der_block.bytes)
    err = _tmp_1
    if err != nil {
        return (nil, fmt::errorf("failed to parse Pebble root CA DER: %v", err))
    }
    roots.add_cert(root_ca)
    return (roots, nil)
}

// environmentConfig describes the Pebble configuration, and configuration
// shared between pebble and pebble-challtestsrv.
struct EnvironmentConfig {
    private PebbleConfig,
    dns_port: uint32,
}

// defaultConfig returns an environmentConfig populated with default values.
// The provided pebbleDir is used to specify certificate/private key paths
// for the HTTPS ACME interface.
function default_config(pebble_dir: string) -> EnvironmentConfig {
    return EnvironmentConfig { PebbleConfig: PebbleConfig { listen_address: fmt::sprintf("127.0.0.1:%d", take_next_port()), management_listen_address: fmt::sprintf("127.0.0.1:%d", take_next_port()), http_port: take_next_port(), tls_port: take_next_port(), certificate: fmt::sprintf("%s/test/certs/localhost/cert.pem", pebble_dir), private_key: fmt::sprintf("%s/test/certs/localhost/key.pem", pebble_dir), ocsp_responder_url: "", external_account_binding_required: false, external_account_mac_keys: ({string: string})::new(), domain_blocklist: ([string]) { "blocked-domain.example" }, profiles: ({string: struct { export description: string `json:"Description" xml:"Description,xdefault"`, export validity_period: uint64 `json:"ValidityPeriod" xml:"ValidityPeriod,xdefault"` }}) { "default": struct { export description: string `json:"Description" xml:"Description,xdefault"`, export validity_period: uint64 `json:"ValidityPeriod" xml:"ValidityPeriod,xdefault"` } { description: "default profile", validity_period: 3600 } }, retry_after: struct { export authz: integer `json:"Authz" xml:"Authz,xdefault"`, export order: integer `json:"Order" xml:"Order,xdefault"` } { authz: 3, order: 5 } }, dns_port: take_next_port() }
}

// pebbleConfig matches the JSON structure of the Pebble configuration file.
struct PebbleConfig {
    export listen_address: string `json:"ListenAddress" xml:"ListenAddress,xdefault"`,
    export management_listen_address: string `json:"ManagementListenAddress" xml:"ManagementListenAddress,xdefault"`,
    export http_port: uint32 `json:"HTTPPort" xml:"HTTPPort,xdefault"`,
    export tls_port: uint32 `json:"TLSPort" xml:"TLSPort,xdefault"`,
    export certificate: string `json:"Certificate" xml:"Certificate,xdefault"`,
    export private_key: string `json:"PrivateKey" xml:"PrivateKey,xdefault"`,
    export ocsp_responder_url: string `json:"OCSPResponderURL" xml:"OCSPResponderURL,xdefault"`,
    export external_account_binding_required: boolean `json:"ExternalAccountBindingRequired" xml:"ExternalAccountBindingRequired,xdefault"`,
    export external_account_mac_keys: {string: string} `json:"ExternalAccountMACKeys" xml:"ExternalAccountMACKeys,xdefault"`,
    export domain_blocklist: [string] `json:"DomainBlocklist" xml:"DomainBlocklist,xdefault"`,
    export profiles: {string: struct { export description: string `json:"Description" xml:"Description,xdefault"`, export validity_period: uint64 `json:"ValidityPeriod" xml:"ValidityPeriod,xdefault"` }} `json:"Profiles" xml:"Profiles,xdefault"`,
    export retry_after: struct { export authz: integer `json:"Authz" xml:"Authz,xdefault"`, export order: integer `json:"Order" xml:"Order,xdefault"` } `json:"RetryAfter" xml:"RetryAfter,xdefault"`,
}

function take_next_port() -> uint32 {
    return next_port.add(1) - 1
}

// startPebbleEnvironment is a test helper that spawns Pebble and Pebble
// challenge test server processes based on the provided environmentConfig. The
// processes will be torn down when the test ends.
function start_pebble_environment(t: &testing::T, mutable config: &EnvironmentConfig) -> Environment {
    t.helper()
    let mutable pebble_dir: string = ""
    if *pebble_local_dir != "" {
        pebble_dir = *pebble_local_dir
    } else {
        pebble_dir = fetch_module(t, "github.com/letsencrypt/pebble/v2", PEBBLE_MOD_VERSION)
    }
    let bin_dir = prepare_binaries(t, pebble_dir)
    if config == nil {
        let cfg = default_config(pebble_dir)
        config = &cfg
    }
    let marshal_config = struct { export pebble: PebbleConfig `json:"Pebble" xml:"Pebble,xdefault"` } { pebble: config.PebbleConfig }
    let (config_data, mutable err) = json::marshal(marshal_config)
    if err != nil {
        t.fatalf("failed to marshal config: %v", err)
    }
    let (config_file, _tmp) = os::create_temp("", "pebble-config-*.json")
    err = _tmp
    if err != nil {
        t.fatalf("failed to create temp config file: %v", err)
    }
    t.cleanup(function() {
        os::remove(config_file.name())
    })
    {
        let (_, mutable err_1) = config_file.write(config_data)
        if err_1 != nil {
            t.fatalf("failed to write config file: %v", err_1)
        }
    }
    config_file.close()
    t.logf("pebble dir: %s", pebble_dir)
    t.logf("config file: %s", config_file.name())
    spawn_server_process(t, bin_dir, "pebble", "-config", config_file.name(), "-dnsserver", fmt::sprintf("127.0.0.1:%d", config.dns_port), "-strict")
    spawn_server_process(t, bin_dir, "pebble-challtestsrv", "-dnsserver", fmt::sprintf(":%d", config.dns_port), "-defaultIPv6", "", "-management", fmt::sprintf(":%d", take_next_port()), "-doh", "", "-http01", "", "-tlsalpn01", "", "-https01", "")
    wait_for_server(t, config.PebbleConfig.listen_address)
    wait_for_server(t, fmt::sprintf("127.0.0.1:%d", config.dns_port))
    t.log("pebble environment ready")
    let ca_cert_path = filepath::join(pebble_dir, "test/certs/pebble.minica.pem")
    let (ca_cert, _tmp_1) = os::read_file(ca_cert_path)
    err = _tmp_1
    if err != nil {
        t.fatalf("failed to read CA certificate %s: %v", ca_cert_path, err)
    }
    let ca_cert_pool = x509::new_cert_pool()
    if not ca_cert_pool.append_certs_from_pem(ca_cert) {
        t.fatalf("failed to parse CA certificate %s", ca_cert_path)
    }
    let http_client = &http::Client { transport: &http::Transport { tls_client_config: &tls::Config { root_c_as: ca_cert_pool } } }
    let (key, _tmp_2) = ecdsa::generate_key(elliptic::p256(), rand::reader)
    err = _tmp_2
    if err != nil {
        t.fatalf("failed to generate account key: %v", err)
    }
    let client = &acme::Client { key: key, http_client_field: http_client, directory_url_field: fmt::sprintf("https://%s/dir", config.listen_address) }
    (_, err) = client.discover(context::todo())
    if err != nil {
        t.fatalf("failed to discover ACME directory: %v", err)
    }
    return Environment { config: config, client: client }
}

function wait_for_server(t: &testing::T, addr: string) {
    t.helper()
    {
        let mutable i = 0
        while i < 20 {
            {
                let (conn, err) = net::dial("tcp", addr)
                if err == nil {
                    conn.close()
                    return
                }
            }
            time::sleep(((i * 100) as time::Duration) * time::MILLISECOND)
            i += 1
        }
    }
    t.fatalf("failed to connect to %q after 20 tries", addr)
}

// fetchModule fetches the module at the given version and returns the directory
// containing its source tree. It skips the test if fetching modules is not
// possible in this environment.
//
// Copied from the stdlib cryptotest.FetchModule and adapted to not rely on the
// stdlib internal testenv package.
function fetch_module(t: &testing::T, module_: string, version: string) -> string {
    let (out, mutable err) = exec::command("go", "env", "GOMODCACHE").output()
    if err != nil {
        t.errorf("go env GOMODCACHE: %v\n%s", err, out)
        {
            let (ee, ok) = try_as<&exec::ExitError>(err)
            if ok {
                t.logf("%s", ee.stderr)
            }
        }
        t.fail_now()
    }
    let mutable modcache_ok = false
    {
        let gomodcache = (bytes::trim_space(out) as string)
        if gomodcache != "" {
            {
                let (_, mutable err_1) = os::stat(gomodcache)
                if err_1 == nil {
                    modcache_ok = true
                }
            }
        }
    }
    if not modcache_ok {
        t.setenv("GOMODCACHE", t.temp_dir())
        t.setenv("GOFLAGS", os::getenv("GOFLAGS") + " -modcacherw")
    }
    t.logf("fetching %s@%s\n", module_, version)
    let (output, _tmp) = exec::command("go", "mod", "download", "-json", module_ + "@" + version).combined_output()
    err = _tmp
    if err != nil {
        t.fatalf("failed to download %s@%s: %s\n%s\n", module_, version, err, output)
    }
    let j: struct { export dir: string `json:"Dir" xml:"Dir,xdefault"` } = struct { export dir: string `json:"Dir" xml:"Dir,xdefault"` } {}
    {
        let mutable err_2 = json::unmarshal(output, &j)
        if err_2 != nil {
            t.fatalf("failed to parse 'go mod download': %s\n%s\n", err_2, output)
        }
    }
    return j.dir
}

function prepare_binaries(t: &testing::T, pebble_dir: string) -> string {
    t.helper()
    let bin_dir = t.temp_dir()
    let build = function(cmd: string) {
        t.logf("building %s", cmd)
        let mutable build_cmd = exec::command("go", "build", "-o", filepath::join(bin_dir, cmd), "-mod", "mod", "./cmd/" + cmd)
        build_cmd.dir = pebble_dir
        let (output, err) = build_cmd.combined_output()
        if err != nil {
            t.fatalf("failed to build %s: %s\n%s\n", cmd, err, output)
        }
    }
    build("pebble")
    build("pebble-challtestsrv")
    return bin_dir
}

function spawn_server_process(t: &testing::T, dir: string, cmd: string, args: [string]...) {
    t.helper()
    let stdout: bytes::Buffer = bytes::Buffer {}
    let stderr: bytes::Buffer = bytes::Buffer {}
    let mutable cmd_instance = exec::command("./" + cmd, args...)
    cmd_instance.dir = dir
    cmd_instance.stdout = &stdout
    cmd_instance.stderr = &stderr
    {
        let err = cmd_instance.start()
        if err != nil {
            t.fatalf("failed to start %s: %v", cmd, err)
        }
    }
    t.cleanup(function() {
        cmd_instance.process.kill()
        cmd_instance.wait()
        if t.failed() or testing::verbose() {
            t.logf("=== %s output ===", cmd)
            if stdout.len() > 0 {
                t.logf("stdout:\n%s", strings::trim_space(stdout.string()))
            }
            if stderr.len() > 0 {
                t.logf("stderr:\n%s", strings::trim_space(stderr.string()))
            }
        }
    })
}
