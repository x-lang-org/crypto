// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// The acmeprober program runs against an actual ACME CA implementation.
// It spins up an HTTP server to fulfill authorization challenges
// or execute a DNS script to provision a response to dns-01 challenge.
//
// For http-01 and tls-alpn-01 challenge types this requires the ACME CA
// to be able to reach the HTTP server.
//
// A usage example:
//
//	go run prober.go \
//	  -d https://acme-staging-v02.api.letsencrypt.org/directory \
//	  -f order \
//	  -t http-01 \
//	  -a :8080 \
//	  -domain some.example.org
//
// The above assumes a TCP tunnel from some.example.org:80 to 0.0.0.0:8080
// in order for the test to be able to fulfill http-01 challenge.
// To test tls-alpn-01 challenge, 443 port would need to be tunneled
// to 0.0.0.0:8080.
// When running with dns-01 challenge type, use -s argument instead of -a.

module main

import context
import crypto
import crypto.ecdsa
import crypto.elliptic
import crypto.rand
import crypto.tls
import crypto.x509
import encoding.pem
import errors
import flag
import fmt
import log
import net
import net.http
import os
import os.exec
import strings
import time
import "golang.org/x/crypto/acme"

// ACME CA directory URL.
// Let's Encrypt v2 prod: https://acme-v02.api.letsencrypt.org/directory
// Let's Encrypt v2 staging: https://acme-staging-v02.api.letsencrypt.org/directory
// See the following for more CAs implementing ACME protocol:
// https://en.wikipedia.org/wiki/Automated_Certificate_Management_Environment#CAs_&_PKIs_that_offer_ACME_certificates
let directory = flag::string_val("d", "", "ACME directory URL.")
let reginfo = flag::string_val("r", "", "ACME account registration info.")
let flow = flag::string_val("f", "", "Flow to run: \"order\" or \"preauthz\" (RFC8555).")
let chaltyp = flag::string_val("t", "", "Challenge type: tls-alpn-01, http-01 or dns-01.")
let addr = flag::string_val("a", "", "Local server address for tls-alpn-01 and http-01.")
let dnsscript = flag::string_val("s", "", "Script to run for provisioning dns-01 challenges.")
let domain = flag::string_val("domain", "", "Space separate domain identifiers.")
let ipaddr = flag::string_val("ip", "", "Space separate IP address identifiers.")

function main() {
    flag::usage = function() {
        fmt::fprintln(flag::command_line.output(), "\nThe prober program runs against an actual ACME CA implementation.\nIt spins up an HTTP server to fulfill authorization challenges\nor execute a DNS script to provision a response to dns-01 challenge.\n\nFor http-01 and tls-alpn-01 challenge types this requires the ACME CA\nto be able to reach the HTTP server.\n\nA usage example:\n\n    go run prober.go \\\n      -d https://acme-staging-v02.api.letsencrypt.org/directory \\\n      -f order \\\n      -t http-01 \\\n      -a :8080 \\\n      -domain some.example.org\n\nThe above assumes a TCP tunnel from some.example.org:80 to 0.0.0.0:8080\nin order for the test to be able to fulfill http-01 challenge.\nTo test tls-alpn-01 challenge, 443 port would need to be tunneled\nto 0.0.0.0:8080.\nWhen running with dns-01 challenge type, use -s argument instead of -a.\n\t\t")
        flag::print_defaults()
    }
    flag::parse()
    let mutable identifiers = acme::domain_i_ds(strings::fields(*domain)...)
    identifiers = identifiers.extend(acme::ipi_ds(strings::fields(*ipaddr)...))
    if identifiers.length() == 0 {
        log::fatal("at least one domain or IP addr identifier is required")
    }
    let (ctx, cancel) = context::with_timeout(context::background(), 10 * time::MINUTE)
    defer cancel()
    let (akey, err) = ecdsa::generate_key(elliptic::p256(), rand::reader)
    if err != nil {
        log::fatal(err)
    }
    let cl = &acme::Client { key: akey, directory_url_field: *directory }
    let a = &acme::Account { contact: strings::fields(*reginfo) }
    {
        let (_, err_1) = cl.register(ctx, a, acme::accept_tos)
        if err_1 != nil {
            log::fatalf("Register: %v", err_1)
        }
    }
    let p = &Prober { client: cl, chal_type: *chaltyp, local_addr: *addr, dns_script: *dnsscript }
    when *flow is {
        "order" => {
            p.run_order(ctx, identifiers)
        }
        "preauthz" => {
            p.run_preauthz(ctx, identifiers)
        }
        _ => {
            log::fatalf("unknown flow: %q", *flow)
        }
    }
    if p.errors.length() > 0 {
        os::exit(1)
    }
}

struct Prober {
    client: &acme::Client,
    chal_type: string,
    local_addr: string,
    dns_script: string,
    errors: [Error],
}

function (mutable p: &Prober).errorf(format: string, a: [any]...) {
    let err = fmt::errorf(format, a...)
    log::print(err)
    p.errors = p.errors.appending(err)
}

function (p: &Prober).run_order(ctx: context::Context, identifiers: [acme::AuthzID]) {
    let (o, mutable err) = p.client.authorize_order(ctx, identifiers)
    if err != nil {
        log::fatalf("AuthorizeOrder: %v", err)
    }
    let mutable zurls: [string] = nil
    for u in o.authz_ur_ls {
        let (z, mutable err_1) = p.client.get_authorization(ctx, u)
        if err_1 != nil {
            log::fatalf("GetAuthorization(%q): %v", u, err_1)
        }
        log::printf("%+v", z)
        if z.status != acme::STATUS_PENDING {
            log::printf("authz status is %q; skipping", z.status)
            continue
        }
        {
            let mutable err_2 = p.fulfill(ctx, z)
            if err_2 != nil {
                log::fatalf("fulfill(%s): %v", z.uri, err_2)
            }
        }
        zurls = zurls.appending(z.uri)
        log::printf("authorized for %+v", z.identifier)
    }
    log::print("all challenges are done")
    {
        let (_, mutable err_3) = p.client.wait_order(ctx, o.uri)
        if err_3 != nil {
            log::fatalf("WaitOrder(%q): %v", o.uri, err_3)
        }
    }
    let (csr, certkey) = new_csr(identifiers)
    let (der, curl, _tmp) = p.client.create_cert_from_order(ctx, o, csr, true)
    err = _tmp
    if err != nil {
        log::fatalf("CreateCertFromOrder: %v", err)
    }
    log::printf("cert URL: %s", curl)
    {
        let mutable err_4 = check_cert(der, identifiers)
        if err_4 != nil {
            p.errorf("invalid cert: %v", err_4)
        }
    }
    for v in zurls {
        {
            let mutable err_5 = p.client.revoke_authorization(ctx, v)
            if err_5 != nil {
                p.errorf("RevokAuthorization(%q): %v", v, err_5)
                continue
            }
        }
    }
    {
        let mutable err_6 = p.client.deactivate_reg(ctx)
        if err_6 != nil {
            p.errorf("DeactivateReg: %v", err_6)
        }
    }
    {
        let mutable err_7 = p.client.revoke_cert(ctx, certkey, der[0], acme::CRL_REASON_CESSATION_OF_OPERATION)
        if err_7 != nil {
            p.errorf("RevokeCert: %v", err_7)
        }
    }
}

function (p: &Prober).run_preauthz(ctx: context::Context, identifiers: [acme::AuthzID]) {
    let (dir, mutable err) = p.client.discover(ctx)
    if err != nil {
        log::fatalf("Discover: %v", err)
    }
    if dir.authz_url == "" {
        log::fatal("CA does not support pre-authorization")
    }
    let mutable zurls: [string] = nil
    for id in identifiers {
        let (z, mutable err_1) = authorize(ctx, p.client, id)
        if err_1 != nil {
            log::fatalf("AuthorizeID(%+v): %v", z, err_1)
        }
        if z.status == acme::STATUS_VALID {
            log::printf("authz %s is valid; skipping", z.uri)
            continue
        }
        {
            let mutable err_2 = p.fulfill(ctx, z)
            if err_2 != nil {
                log::fatalf("fulfill(%s): %v", z.uri, err_2)
            }
        }
        zurls = zurls.appending(z.uri)
        log::printf("authorized for %+v", id)
    }
    log::print("all challenges are done")
    let (o, _tmp) = p.client.authorize_order(ctx, identifiers)
    err = _tmp
    if err != nil {
        log::fatalf("AuthorizeOrder: %v", err)
    }
    let (wait_ctx, cancel) = context::with_timeout(ctx, time::MINUTE)
    defer cancel()
    {
        let (_, mutable err_3) = p.client.wait_order(wait_ctx, o.uri)
        if err_3 != nil {
            log::fatalf("WaitOrder(%q): %v", o.uri, err_3)
        }
    }
    let (csr, certkey) = new_csr(identifiers)
    let (der, curl, _tmp_1) = p.client.create_cert_from_order(ctx, o, csr, true)
    err = _tmp_1
    if err != nil {
        log::fatalf("CreateCertFromOrder: %v", err)
    }
    log::printf("cert URL: %s", curl)
    {
        let mutable err_4 = check_cert(der, identifiers)
        if err_4 != nil {
            p.errorf("invalid cert: %v", err_4)
        }
    }
    for v in zurls {
        {
            let mutable err_5 = p.client.revoke_authorization(ctx, v)
            if err_5 != nil {
                p.errorf("RevokeAuthorization(%q): %v", v, err_5)
                continue
            }
        }
    }
    {
        let mutable err_6 = p.client.deactivate_reg(ctx)
        if err_6 != nil {
            p.errorf("DeactivateReg: %v", err_6)
        }
    }
    {
        let mutable err_7 = p.client.revoke_cert(ctx, certkey, der[0], acme::CRL_REASON_CESSATION_OF_OPERATION)
        if err_7 != nil {
            p.errorf("RevokeCert: %v", err_7)
        }
    }
}

function (p: &Prober).fulfill(ctx: context::Context, z: &acme::Authorization) -> Error {
    let mutable chal: &acme::Challenge = nil
    for (i, c) in z.challenges {
        log::printf("challenge %d: %+v", i, c)
        if c.type == p.chal_type {
            log::printf("picked %s for authz %s", c.uri, z.uri)
            chal = c
        }
    }
    if chal == nil {
        return fmt::errorf("challenge type %q wasn't offered for authz %s", p.chal_type, z.uri)
    }
    when chal.type is {
        "tls-alpn-01" => {
            return p.run_tlsalpn01(ctx, z, chal)
        }
        "http-01" => {
            return p.run_http01(ctx, z, chal)
        }
        "dns-01" => {
            return p.run_dns01(ctx, z, chal)
        }
        _ => {
            return fmt::errorf("unknown challenge type %q", chal.type)
        }
    }
}

function (p: &Prober).run_tlsalpn01(ctx: context::Context, z: &acme::Authorization, chal: &acme::Challenge) -> Error {
    let (token_cert, err) = p.client.tlsalpn01_challenge_cert(chal.token, z.identifier.value)
    if err != nil {
        return fmt::errorf("TLSALPN01ChallengeCert: %v", err)
    }
    let s = &http::Server { addr: p.local_addr, tls_config: &tls::Config { next_protos: ([string]) { acme::ALPN_PROTO }, get_certificate: function(hello: &tls::ClientHelloInfo) -> (&tls::Certificate, Error) {
        log::printf("hello: %+v", hello)
        return (&token_cert, nil)
    } }, handler: (function(w: http::ResponseWriter, r: &http::Request) {
        log::printf("%s %s", r.method, r.url)
        w.write_header(http::STATUS_NOT_FOUND)
    } as http::HandlerFunc) }
    concurrently { s.listen_and_serve_tls("", "") }
    defer s.close()
    {
        let (_, err_1) = p.client.accept(ctx, chal)
        if err_1 != nil {
            return fmt::errorf("Accept(%q): %v", chal.uri, err_1)
        }
    }
    let (_, zerr) = p.client.wait_authorization(ctx, z.uri)
    return zerr
}

function (p: &Prober).run_http01(ctx: context::Context, z: &acme::Authorization, chal: &acme::Challenge) -> Error {
    let (body, err) = p.client.http01_challenge_response(chal.token)
    if err != nil {
        return fmt::errorf("HTTP01ChallengeResponse: %v", err)
    }
    let s = &http::Server { addr: p.local_addr, handler: (function(w: http::ResponseWriter, r: &http::Request) {
        log::printf("%s %s", r.method, r.url)
        if r.url.path != p.client.http01_challenge_path(chal.token) {
            w.write_header(http::STATUS_NOT_FOUND)
            return
        }
        w.write((body as [byte]))
    } as http::HandlerFunc) }
    concurrently { s.listen_and_serve() }
    defer s.close()
    {
        let (_, err_1) = p.client.accept(ctx, chal)
        if err_1 != nil {
            return fmt::errorf("Accept(%q): %v", chal.uri, err_1)
        }
    }
    let (_, zerr) = p.client.wait_authorization(ctx, z.uri)
    return zerr
}

function (p: &Prober).run_dns01(ctx: context::Context, z: &acme::Authorization, chal: &acme::Challenge) -> Error {
    let (token, err) = p.client.dns01_challenge_record(chal.token)
    if err != nil {
        return fmt::errorf("DNS01ChallengeRecord: %v", err)
    }
    let name = fmt::sprintf("_acme-challenge.%s", z.identifier.value)
    let mutable cmd = exec::command_context(ctx, p.dns_script, name, token)
    cmd.stdin = os::stdin
    cmd.stdout = os::stdout
    cmd.stderr = os::stderr
    {
        let err_1 = cmd.run()
        if err_1 != nil {
            return fmt::errorf("%s: %v", p.dns_script, err_1)
        }
    }
    {
        let (_, err_2) = p.client.accept(ctx, chal)
        if err_2 != nil {
            return fmt::errorf("Accept(%q): %v", chal.uri, err_2)
        }
    }
    let (_, zerr) = p.client.wait_authorization(ctx, z.uri)
    return zerr
}

function authorize(ctx: context::Context, client: &acme::Client, id: acme::AuthzID) -> (&acme::Authorization, Error) {
    if id.type == "ip" {
        return client.authorize_ip(ctx, id.value)
    }
    return client.authorize(ctx, id.value)
}

function check_cert(der_chain: [[byte]], id: [acme::AuthzID]) -> Error {
    if der_chain.length() == 0 {
        return errors::new("cert chain is zero bytes")
    }
    for (i, b) in der_chain {
        let (crt, err) = x509::parse_certificate(b)
        if err != nil {
            return fmt::errorf("%d: ParseCertificate: %v", i, err)
        }
        log::printf("%d: serial: 0x%s", i, crt.serial_number)
        log::printf("%d: subject: %s", i, crt.subject)
        log::printf("%d: issuer: %s", i, crt.issuer)
        log::printf("%d: expires in %.1f day(s)", i, time::until(crt.not_after).hours() / 24)
        if i > 0 {
            continue
        }
        let p = &pem::Block { type: "CERTIFICATE", bytes: b }
        log::printf("%d: leaf:\n%s", i, pem::encode_to_memory(p))
        for v in id {
            {
                let err_1 = crt.verify_hostname(v.value)
                if err_1 != nil {
                    return err_1
                }
            }
        }
    }
    return nil
}

function new_csr(identifiers: [acme::AuthzID]) -> ([byte], crypto::Signer) {
    let mutable csr: x509::CertificateRequest = x509::CertificateRequest {}
    for id in identifiers {
        when id.type is {
            "dns" => {
                csr.dns_names = csr.dns_names.appending(id.value)
            }
            "ip" => {
                csr.ip_addresses = csr.ip_addresses.appending(net::parse_ip(id.value))
            }
            _ => {
                panic(fmt::sprintf("newCSR: unknown identifier type %q", id.type))
            }
        }
    }
    let (k, mutable err) = ecdsa::generate_key(elliptic::p256(), rand::reader)
    if err != nil {
        panic(fmt::sprintf("newCSR: ecdsa.GenerateKey for a cert: %v", err))
    }
    let (b, _tmp) = x509::create_certificate_request(rand::reader, &csr, k)
    err = _tmp
    if err != nil {
        panic(fmt::sprintf("newCSR: x509.CreateCertificateRequest: %v", err))
    }
    return (b, k)
}
