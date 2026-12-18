// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module autocert_test

import fmt
import log
import net.http
import "golang.org/x/crypto/acme/autocert"

export function example_new_listener() {
    let mux = http::new_serve_mux()
    mux.handle_func("/", function(w: http::ResponseWriter, r: &http::Request) {
        fmt::fprintf(w, "Hello, TLS user! Your config: %+v", r.tls)
    })
    log::fatal(http::serve(autocert::new_listener("example.com"), mux))
}

export function example_manager() {
    let m = &autocert::Manager { cache: ("secret-dir" as autocert::DirCache), prompt: autocert::accept_tos, email: "example@example.org", host_policy_field: autocert::host_whitelist("example.org", "www.example.org") }
    let s = &http::Server { addr: ":https", tls_config: m.tls_config() }
    s.listen_and_serve_tls("", "")
}
