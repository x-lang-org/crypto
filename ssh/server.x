// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module ssh

import bytes
import errors
import fmt
import io
import net
import slices
import strings

// The Permissions type holds fine-grained permissions that are
// specific to a user or a specific authentication method for a user.
// The Permissions value for a successful authentication attempt is
// available in ServerConn, so it can be used to pass information from
// the user-authentication phase to the application layer.
export struct Permissions {
    export critical_options: {string: string} `json:"CriticalOptions" xml:"CriticalOptions,xdefault"`,
    export extensions: {string: string} `json:"Extensions" xml:"Extensions,xdefault"`,
    export extra_data: {any: any} `json:"ExtraData" xml:"ExtraData,xdefault"`,
}

// GSSAPIWithMICConfig includes the server callbacks for gssapi-with-mic
// authentication. If either field is nil, gssapi-with-mic is considered not
// configured.
export struct GSSAPIWithMICConfig {
    export allow_login: (conn: ConnMetadata, src_name: string) -> (&Permissions, Error) `json:"AllowLogin" xml:"AllowLogin,xdefault"`,
    export server: GSSAPIServer `json:"Server" xml:"Server,xdefault"`,
}

function gssapi_with_mic_configured(config: &GSSAPIWithMICConfig) -> boolean {
    return (config != nil) and (config.allow_login != nil) and (config.server != nil)
}

// SendAuthBanner implements [ServerPreAuthConn].
export function (s: &Connection).send_auth_banner(msg: string) -> Error {
    return s.transport.write_packet(marshal(&UserAuthBannerMsg { message: msg }))
}

function (self_recv: &Connection).unexported_method_for_future_proofing() {
}

// ServerPreAuthConn is the interface available on an incoming server
// connection before authentication has completed.
export interface ServerPreAuthConn extends ConnMetadata {
    private function unexported_method_for_future_proofing()
    function send_auth_banner(string) -> Error
}

// noTouchRequiredExtension is the extension name used by OpenSSH in
// authorized_keys options and certificate extensions to mark keys
// whose signatures do not need to assert user presence (touch). See
// ssh-keygen(1) and sshd(8).
const NO_TOUCH_REQUIRED_EXTENSION = "no-touch-required"

// noTouchAllowed reports whether the user presence requirement on
// SK signatures should be waived for this authentication attempt. The
// requirement is waived when the "no-touch-required" extension is
// present either in the Permissions returned by the auth callback
// (authorized_keys-level opt-out) or in the certificate's own
// Extensions (CA-level opt-out), matching OpenSSH behavior. OpenSSH
// reads the per-key opt-out only from cert Extensions and
// authorized_keys options (never from CriticalOptions); we follow the
// same rule.
function no_touch_allowed(pub_key: PublicKey, perms: &Permissions) -> boolean {
    if perms != nil {
        {
            let (_, ok) = perms.extensions[NO_TOUCH_REQUIRED_EXTENSION]
            if ok {
                return true
            }
        }
    }
    {
        let (cert, ok_1) = try_as<&Certificate>(pub_key)
        if ok_1 {
            {
                let (_, ok_2) = cert.extensions[NO_TOUCH_REQUIRED_EXTENSION]
                if ok_2 {
                    return true
                }
            }
        }
    }
    return false
}

// skKeyWithoutUP returns a PublicKey equivalent to pubKey but whose
// Verify accepts SK signatures with the user-presence flag clear. If
// pubKey is not (and does not wrap) an SK key, pubKey is returned
// unchanged. The returned value never mutates pubKey: for SK keys a
// shallow copy is made so that the noTouchRequired flag is set only on
// the clone.
//
// The implementation is iterative rather than recursive. When pubKey
// is a *Certificate we unwrap exactly one level to look at the inner
// key. The SSH cert format forbids Certificate.Key from being another
// Certificate (parseCert rejects it), but nothing stops callers from
// constructing such a value directly in Go; a recursive descent could
// otherwise be driven to unbounded depth by a hand-crafted or cyclic
// Certificate. A malformed input of that shape simply returns
// unchanged here.
function sk_key_without_up(pub_key: PublicKey) -> PublicKey {
    let (cert, is_cert) = try_as<&Certificate>(pub_key)
    let mutable target = pub_key
    if is_cert {
        target = cert.key
    }
    let mutable cloned: PublicKey = nil
    when target is {
        &SkECDSAPublicKey as k => {
            let mutable c = *k
            c.no_touch_required = true
            cloned = &c
        }
        &SkEd25519PublicKey as k => {
            let mutable c_1 = *k
            c_1.no_touch_required = true
            cloned = &c_1
        }
        _ => {
            return pub_key
        }
    }
    if not is_cert {
        return cloned
    }
    let mutable c_2 = *cert
    c_2.key = cloned
    return &c_2
}

// ServerConfig holds server specific configuration data. It must not be
// modified after having been passed to an SSH function.
export struct ServerConfig {
    export Config,
    export public_key_auth_algorithms: [string] `json:"PublicKeyAuthAlgorithms" xml:"PublicKeyAuthAlgorithms,xdefault"`,
    host_keys: [Signer],
    export no_client_auth: boolean `json:"NoClientAuth" xml:"NoClientAuth,xdefault"`,
    export no_client_auth_callback: (ConnMetadata) -> (&Permissions, Error) `json:"NoClientAuthCallback" xml:"NoClientAuthCallback,xdefault"`,
    export max_auth_tries: integer `json:"MaxAuthTries" xml:"MaxAuthTries,xdefault"`,
    export password_callback: (conn: ConnMetadata, password: [byte]) -> (&Permissions, Error) `json:"PasswordCallback" xml:"PasswordCallback,xdefault"`,
    export public_key_callback: (conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) `json:"PublicKeyCallback" xml:"PublicKeyCallback,xdefault"`,
    export verified_public_key_callback: (conn: ConnMetadata, key: PublicKey, permissions: &Permissions, signature_algorithm: string) -> (&Permissions, Error) `json:"VerifiedPublicKeyCallback" xml:"VerifiedPublicKeyCallback,xdefault"`,
    export keyboard_interactive_callback: (conn: ConnMetadata, client: KeyboardInteractiveChallenge) -> (&Permissions, Error) `json:"KeyboardInteractiveCallback" xml:"KeyboardInteractiveCallback,xdefault"`,
    export auth_log_callback: (conn: ConnMetadata, method: string, err: Error) -> unit `json:"AuthLogCallback" xml:"AuthLogCallback,xdefault"`,
    export pre_auth_conn_callback: (ServerPreAuthConn) -> unit `json:"PreAuthConnCallback" xml:"PreAuthConnCallback,xdefault"`,
    export server_version: string `json:"ServerVersion" xml:"ServerVersion,xdefault"`,
    export banner_callback: (conn: ConnMetadata) -> string `json:"BannerCallback" xml:"BannerCallback,xdefault"`,
    export gssapi_with_mic_config: &GSSAPIWithMICConfig `json:"GSSAPIWithMICConfig" xml:"GSSAPIWithMICConfig,xdefault"`,
}

// AddHostKey adds a private key as a host key. If an existing host
// key exists with the same public key format, it is replaced. Each server
// config must have at least one host key.
//
// Host keys are used for every key exchange, including those performed
// after the connection is established, and their methods may be called
// concurrently by different connections.
export function (mutable s: &ServerConfig).add_host_key(key: Signer) {
    for (i, k) in s.host_keys {
        if k.public_key().type() == key.public_key().type() {
            s.host_keys[i] = key
            return
        }
    }
    s.host_keys = s.host_keys.appending(key)
}

// cachedPubKey contains the results of querying whether a public key is
// acceptable for a user. This is a FIFO cache.
struct CachedPubKey {
    user: string,
    pub_key_data: [byte],
    result: Error,
    perms: &Permissions,
}

// maxCachedPubKeys is the number of cache entries we store.
//
// Due to consistent misuse of the PublicKeyCallback API, we have reduced this
// to 1, such that the only key in the cache is the most recently seen one. This
// forces the behavior that the last call to PublicKeyCallback will always be
// with the key that is used for authentication.
const MAX_CACHED_PUB_KEYS = 1

// pubKeyCache caches tests for public keys.  Since SSH clients
// will query whether a public key is acceptable before attempting to
// authenticate with it, we end up with duplicate queries for public
// key validity.  The cache only applies to a single ServerConn.
struct PubKeyCache {
    keys: [CachedPubKey],
}

// get returns the result for a given user/algo/key tuple.
function (c: &PubKeyCache).get(user: string, pub_key_data: [byte]) -> (CachedPubKey, boolean) {
    for k in c.keys {
        if (k.user == user) and bytes::equal(k.pub_key_data, pub_key_data) {
            return (k, true)
        }
    }
    return (CachedPubKey {}, false)
}

// add adds the given tuple to the cache.
function (mutable c: &PubKeyCache).add(candidate: CachedPubKey) {
    if c.keys.length() >= MAX_CACHED_PUB_KEYS {
        c.keys = c.keys[1..]
    }
    c.keys = c.keys.appending(candidate)
}

// ServerConn is an authenticated SSH connection, as seen from the
// server
export struct ServerConn {
    export Conn,
    export permissions: &Permissions `json:"Permissions" xml:"Permissions,xdefault"`,
}

// NewServerConn starts a new SSH server with c as the underlying
// transport.  It starts with a handshake and, if the handshake is
// unsuccessful, it closes the connection and returns an error.  The
// Request and NewChannel channels must be serviced, or the connection
// will hang.
//
// The returned error may be of type *ServerAuthError for
// authentication errors.
export function new_server_conn(c: net::Conn, config: &ServerConfig) -> (&ServerConn, Channel<NewChannel>, Channel<&Request>, Error) {
    let mutable full_conf = *config
    full_conf.set_defaults()
    if full_conf.max_auth_tries == 0 {
        full_conf.max_auth_tries = 6
    }
    if full_conf.public_key_auth_algorithms.length() == 0 {
        full_conf.public_key_auth_algorithms = default_pub_key_auth_algos
    } else {
        let algos = slices::delete_func(slices::clone(full_conf.public_key_auth_algorithms), function(algo: string) -> boolean {
            return not slices::contains(supported_pub_key_auth_algos, algo) and not slices::contains(insecure_pub_key_auth_algos, algo)
        })
        if algos.length() == 0 {
            c.close()
            return (nil, nil, nil, errors::new("ssh: no supported public key authentication algorithms"))
        }
        full_conf.public_key_auth_algorithms = algos
    }
    let s = &Connection { SshConn: SshConn { conn: c } }
    let (perms, err) = s.server_handshake(&full_conf)
    if err != nil {
        c.close()
        return (nil, nil, nil, err)
    }
    return (&ServerConn { Conn: s, permissions: perms }, s.Mux.incoming_channels, s.Mux.incoming_requests, nil)
}

// signAndMarshal signs the data with the appropriate algorithm,
// and serializes the result in SSH wire format. algo is the negotiate
// algorithm and may be a certificate type.
function sign_and_marshal(k: AlgorithmSigner, rand: io::Reader, data: [byte], algo: string) -> ([byte], Error) {
    let (sig, err) = k.sign_with_algorithm(rand, data, underlying_algo(algo))
    if err != nil {
        return (nil, err)
    }
    return (marshal(sig), nil)
}

// handshake performs key exchange and user authentication.
function (mutable s: &Connection).server_handshake(config: &ServerConfig) -> (&Permissions, Error) {
    if config.host_keys.length() == 0 {
        return (nil, errors::new("ssh: server has no host keys"))
    }
    if not config.no_client_auth and (config.password_callback == nil) and (config.public_key_callback == nil) and (config.keyboard_interactive_callback == nil) and not gssapi_with_mic_configured(config.gssapi_with_mic_config) {
        return (nil, errors::new("ssh: no authentication methods configured but NoClientAuth is also false"))
    }
    if config.server_version != "" {
        s.server_version_field = (config.server_version as [byte])
    } else {
        s.server_version_field = (PACKAGE_VERSION as [byte])
    }
    let mutable err: Error = nil
    (s.client_version_field, err) = exchange_versions(s.SshConn.conn, s.server_version_field)
    if err != nil {
        return (nil, err)
    }
    let tr = new_transport(s.SshConn.conn, config.rand, false)
    s.transport = new_server_transport(tr, s.client_version_field, s.server_version_field, config)
    {
        let mutable err_1 = s.transport.wait_session()
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    s.session_id_field = s.transport.get_session_id()
    let mutable packet: [byte] = nil
    {
        (packet, err) = s.transport.read_packet()
        if err != nil {
            return (nil, err)
        }
    }
    let service_request: ServiceRequestMsg = ServiceRequestMsg {}
    {
        err = unmarshal(packet, &service_request)
        if err != nil {
            return (nil, err)
        }
    }
    if service_request.service != SERVICE_USER_AUTH {
        return (nil, fmt::errorf("ssh: requested service %q before authenticating", service_request.service))
    }
    let service_accept = ServiceAcceptMsg { service: SERVICE_USER_AUTH }
    {
        let mutable err_2 = s.transport.write_packet(marshal(&service_accept))
        if err_2 != nil {
            return (nil, err_2)
        }
    }
    let (perms, _tmp) = s.server_authenticate(config)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    s.Mux = new_mux(s.transport)
    return (perms, err)
}

// checkSourceAddress matches addr against sourceAddrs, a comma-separated list
// of IP addresses and CIDR blocks. Consistently with OpenSSH, a remote address
// that is not IP-based, such as a Unix domain socket, never matches the list
// and is rejected.
function check_source_address(addr: net::Addr, source_addrs: string) -> Error {
    if addr == nil {
        return errors::new("ssh: no address known for client, but source-address match required")
    }
    let (tcp_addr, ok) = try_as<&net::TCPAddr>(addr)
    if not ok {
        return fmt::errorf("ssh: remote address %v is not a TCP address when checking source-address match", addr)
    }
    for source_addr in strings::split(source_addrs, ",") {
        {
            let allowed_ip = net::parse_ip(source_addr)
            if allowed_ip != nil {
                if allowed_ip.equal(tcp_addr.ip) {
                    return nil
                }
            } else {
                let (_, ip_net, err) = net::parse_cidr(source_addr)
                if err != nil {
                    return fmt::errorf("ssh: error parsing source-address restriction %q: %v", source_addr, err)
                }
                if ip_net.contains(tcp_addr.ip) {
                    return nil
                }
            }
        }
    }
    return fmt::errorf("ssh: remote address %v is not allowed because of source-address restriction", addr)
}

// checkSourceAddressCriticalOption enforces the source-address critical
// option, if present in perms, as documented in Permissions.CriticalOptions.
// A present but empty value matches no address, so it denies authentication,
// consistently with OpenSSH, rather than being treated as absent.
function check_source_address_critical_option(addr: net::Addr, perms: &Permissions) -> Error {
    if perms == nil {
        return nil
    }
    let (saco, ok) = perms.critical_options[SOURCE_ADDRESS_CRITICAL_OPTION]
    if not ok {
        return nil
    }
    return check_source_address(addr, saco)
}

function gss_exchange_token(gssapi_config: &GSSAPIWithMICConfig, mutable token: [byte], s: &Connection, session_id: [byte], user_auth_req: UserAuthRequestMsg) -> (Error, &Permissions, Error) {
    let mutable auth_err: Error = nil
    let mutable perms: &Permissions = nil
    let mutable err: Error = nil
    function() {
        let gss_api_server = gssapi_config.server
        defer gss_api_server.delete_sec_context()
        let mutable src_name: string = ""
        loop {
            let mutable out_token: [byte] = nil
            let mutable need_continue: boolean = false
            (out_token, src_name, need_continue, err) = gss_api_server.accept_sec_context(token)
            if err != nil {
                (auth_err, perms, err) = (err, nil, nil)
                return
            }
            if out_token.length() != 0 {
                {
                    let mutable err_1 = s.transport.write_packet(marshal(&UserAuthGSSAPIToken { token: out_token }))
                    if err_1 != nil {
                        (auth_err, perms, err) = (nil, nil, err_1)
                        return
                    }
                }
            }
            if not need_continue {
                break
            }
            let (packet, mutable err_2) = s.transport.read_packet()
            if err_2 != nil {
                (auth_err, perms, err) = (nil, nil, err_2)
                return
            }
            let user_auth_gssapi_token_req = &UserAuthGSSAPIToken {}
            {
                let mutable err_3 = unmarshal(packet, user_auth_gssapi_token_req)
                if err_3 != nil {
                    (auth_err, perms, err) = (nil, nil, err_3)
                    return
                }
            }
            token = user_auth_gssapi_token_req.token
        }
        let (packet_1, _tmp) = s.transport.read_packet()
        err = _tmp
        if err != nil {
            (auth_err, perms, err) = (nil, nil, err)
            return
        }
        let user_auth_gssapimic_req = &UserAuthGSSAPIMIC {}
        {
            let mutable err_4 = unmarshal(packet_1, user_auth_gssapimic_req)
            if err_4 != nil {
                (auth_err, perms, err) = (nil, nil, err_4)
                return
            }
        }
        let mic = build_mic((session_id as string), user_auth_req.user, user_auth_req.service, user_auth_req.method)
        {
            let mutable err_5 = gss_api_server.verify_mic(mic, user_auth_gssapimic_req.mic)
            if err_5 != nil {
                (auth_err, perms, err) = (err_5, nil, nil)
                return
            }
        }
        (perms, auth_err) = gssapi_config.allow_login(s, src_name)
        (auth_err, perms, err) = (auth_err, perms, nil)
        return
    }()
    return (auth_err, perms, err)
}

// isAlgoCompatible checks if the signature format is compatible with the
// selected algorithm taking into account edge cases that occur with old
// clients.
function is_algo_compatible(algo: string, sig_format: string) -> boolean {
    if is_rsa(algo) and is_rsa(sig_format) {
        return true
    }
    return underlying_algo(algo) == sig_format
}

// ServerAuthError represents server authentication errors and is
// sometimes returned by NewServerConn. It appends any authentication
// errors that may occur, and is returned if all of the authentication
// methods provided by the user failed to authenticate.
export struct ServerAuthError {
    export errors: [Error] `json:"Errors" xml:"Errors,xdefault"`,
}

export function (l: ServerAuthError).error() -> string {
    let mutable errs: [string] = nil
    for err in l.errors {
        errs = errs.appending(err.error())
    }
    return "[" + strings::join(errs, ", ") + "]"
}

// ServerAuthCallbacks defines server-side authentication callbacks.
export struct ServerAuthCallbacks {
    export password_callback: (conn: ConnMetadata, password: [byte]) -> (&Permissions, Error) `json:"PasswordCallback" xml:"PasswordCallback,xdefault"`,
    export public_key_callback: (conn: ConnMetadata, key: PublicKey) -> (&Permissions, Error) `json:"PublicKeyCallback" xml:"PublicKeyCallback,xdefault"`,
    export keyboard_interactive_callback: (conn: ConnMetadata, client: KeyboardInteractiveChallenge) -> (&Permissions, Error) `json:"KeyboardInteractiveCallback" xml:"KeyboardInteractiveCallback,xdefault"`,
    export gssapi_with_mic_config: &GSSAPIWithMICConfig `json:"GSSAPIWithMICConfig" xml:"GSSAPIWithMICConfig,xdefault"`,
}

// PartialSuccessError can be returned by any of the [ServerConfig]
// authentication callbacks to indicate to the client that authentication has
// partially succeeded, but further steps are required.
export struct PartialSuccessError {
    export next: ServerAuthCallbacks `json:"Next" xml:"Next,xdefault"`,
}

export function (p: &PartialSuccessError).error() -> string {
    return "ssh: authenticated with partial success"
}

// ErrNoAuth is the error value returned if no
// authentication method has been passed yet. This happens as a normal
// part of the authentication loop, since the client first tries
// 'none' authentication to discover available methods.
// It is returned in ServerAuthError.Errors from NewServerConn.
export let err_no_auth = errors::new("ssh: no auth passed yet")

// BannerError is an error that can be returned by authentication handlers in
// ServerConfig to send a banner message to the client.
export struct BannerError {
    export err: Error `json:"Err" xml:"Err,xdefault"`,
    export message: string `json:"Message" xml:"Message,xdefault"`,
}

export function (b: &BannerError).unwrap() -> Error {
    return b.err
}

export function (b: &BannerError).error() -> string {
    if b.err == nil {
        return b.message
    }
    return b.err.error()
}

// maxAuthServerAttempts caps the total number of SSH_MSG_USERAUTH_REQUEST
// messages the server will process on a single connection, regardless of
// outcome (failure, partial success, public key query, or none). It is a
// backstop against clients that drive the authentication loop indefinitely
// without ever incurring a real failure — for example by repeatedly
// triggering PartialSuccessError or by spamming public key offer queries —
// neither of which increment the MaxAuthTries failure counter.
const MAX_AUTH_SERVER_ATTEMPTS = 128

function (mutable s: &Connection).server_authenticate(config: &ServerConfig) -> (&Permissions, Error) {
    if config.pre_auth_conn_callback != nil {
        config.pre_auth_conn_callback(s)
    }
    let session_id = s.transport.get_session_id()
    let mutable cache: PubKeyCache = PubKeyCache {}
    let mutable perms: &Permissions = nil
    let mutable auth_failures = 0
    let mutable auth_attempts = 0
    let mutable pub_key_query_failures = 0
    let mutable none_auth_count = 0
    let mutable auth_errs: [Error] = nil
    let mutable called_banner_callback: boolean = false
    let mutable partial_success_returned = false
    let mutable auth_config = ServerAuthCallbacks { password_callback: config.password_callback, public_key_callback: config.public_key_callback, keyboard_interactive_callback: config.keyboard_interactive_callback, gssapi_with_mic_config: config.gssapi_with_mic_config }
    label 'user_auth_loop:
    loop {
        if (auth_failures >= config.max_auth_tries) and (config.max_auth_tries > 0) {
            let disc_msg = &DisconnectMsg { reason: 2, message: "too many authentication failures" }
            {
                let mutable err = s.transport.write_packet(marshal(disc_msg))
                if err != nil {
                    return (nil, err)
                }
            }
            auth_errs = auth_errs.appending(disc_msg)
            return (nil, &ServerAuthError { errors: auth_errs })
        }
        if auth_attempts >= MAX_AUTH_SERVER_ATTEMPTS {
            let disc_msg_1 = &DisconnectMsg { reason: 2, message: "too many authentication attempts" }
            {
                let mutable err_1 = s.transport.write_packet(marshal(disc_msg_1))
                if err_1 != nil {
                    return (nil, err_1)
                }
            }
            auth_errs = auth_errs.appending(disc_msg_1)
            return (nil, &ServerAuthError { errors: auth_errs })
        }
        auth_attempts += 1
        let user_auth_req: UserAuthRequestMsg = UserAuthRequestMsg {}
        {
            let (packet, mutable err_2) = s.transport.read_packet()
            if err_2 != nil {
                if err_2 == io::eof {
                    return (nil, &ServerAuthError { errors: auth_errs })
                }
                return (nil, err_2)
            } else {
                {
                    err_2 = unmarshal(packet, &user_auth_req)
                    if err_2 != nil {
                        return (nil, err_2)
                    }
                }
            }
        }
        if user_auth_req.service != SERVICE_SSH {
            return (nil, fmt::errorf("ssh: client attempted to negotiate for unknown service: %q", user_auth_req.service))
        }
        if (s.user_field != user_auth_req.user) and partial_success_returned {
            return (nil, fmt::errorf("ssh: client changed the user after a partial success authentication, previous user %q, current user %q", s.user_field, user_auth_req.user))
        }
        s.user_field = user_auth_req.user
        if not called_banner_callback and (config.banner_callback != nil) {
            called_banner_callback = true
            {
                let msg = config.banner_callback(s)
                if msg != "" {
                    {
                        let mutable err_3 = s.send_auth_banner(msg)
                        if err_3 != nil {
                            return (nil, err_3)
                        }
                    }
                }
            }
        }
        perms = nil
        let mutable auth_err = err_no_auth
        when user_auth_req.method is {
            "none" => {
                none_auth_count += 1
                if config.no_client_auth and not partial_success_returned {
                    if config.no_client_auth_callback != nil {
                        (perms, auth_err) = config.no_client_auth_callback(s)
                    } else {
                        auth_err = nil
                    }
                }
            }
            "password" => {
                if auth_config.password_callback == nil {
                    auth_err = errors::new("ssh: password auth not configured")
                    break
                }
                let mutable payload = user_auth_req.payload
                if (payload.length() < 1) or (payload[0] != 0) {
                    return (nil, parse_error(MSG_USER_AUTH_REQUEST))
                }
                payload = payload[1..]
                let (password_1, _tmp, mutable ok) = parse_string(payload)
                payload = _tmp
                if not ok or (payload.length() > 0) {
                    return (nil, parse_error(MSG_USER_AUTH_REQUEST))
                }
                (perms, auth_err) = auth_config.password_callback(s, password_1)
            }
            "keyboard-interactive" => {
                if auth_config.keyboard_interactive_callback == nil {
                    auth_err = errors::new("ssh: keyboard-interactive auth not configured")
                    break
                }
                let prompter = &SshClientKeyboardInteractive { Connection: s }
                (perms, auth_err) = auth_config.keyboard_interactive_callback(s, prompter.challenge)
            }
            "publickey" => {
                if auth_config.public_key_callback == nil {
                    auth_err = errors::new("ssh: publickey auth not configured")
                    break
                }
                let mutable payload_1 = user_auth_req.payload
                if payload_1.length() < 1 {
                    return (nil, parse_error(MSG_USER_AUTH_REQUEST))
                }
                let is_query = payload_1[0] == 0
                payload_1 = payload_1[1..]
                let (algo_bytes, _tmp_1, mutable ok_1) = parse_string(payload_1)
                payload_1 = _tmp_1
                if not ok_1 {
                    return (nil, parse_error(MSG_USER_AUTH_REQUEST))
                }
                let algo = (algo_bytes as string)
                if not slices::contains(config.public_key_auth_algorithms, underlying_algo(algo)) {
                    auth_err = fmt::errorf("ssh: algorithm %q not accepted", algo)
                    break
                }
                let (pub_key_data, _tmp_2, _tmp_3) = parse_string(payload_1)
                payload_1 = _tmp_2
                ok_1 = _tmp_3
                if not ok_1 {
                    return (nil, parse_error(MSG_USER_AUTH_REQUEST))
                }
                let (pub_key, mutable err_4) = parse_public_key(pub_key_data)
                if err_4 != nil {
                    auth_err = err_4
                    break
                }
                let (mutable candidate, _tmp_4) = cache.get(s.user_field, pub_key_data)
                ok_1 = _tmp_4
                if not ok_1 {
                    candidate.user = s.user_field
                    candidate.pub_key_data = pub_key_data
                    (candidate.perms, candidate.result) = auth_config.public_key_callback(s, pub_key)
                    let (_, is_partial_success_error) = try_as<&PartialSuccessError>(candidate.result)
                    if is_partial_success_error and (config.verified_public_key_callback != nil) {
                        return (nil, errors::new("ssh: invalid library usage: PublicKeyCallback must not return partial success when VerifiedPublicKeyCallback is defined"))
                    }
                    if (candidate.result == nil) or is_partial_success_error {
                        {
                            let mutable err_5 = check_source_address_critical_option(s.remote_addr(), candidate.perms)
                            if err_5 != nil {
                                candidate.result = err_5
                            }
                        }
                    }
                    cache.add(candidate)
                }
                if is_query {
                    if payload_1.length() > 0 {
                        return (nil, parse_error(MSG_USER_AUTH_REQUEST))
                    }
                    let (_, is_partial_success_error_1) = try_as<&PartialSuccessError>(candidate.result)
                    if (candidate.result == nil) or is_partial_success_error_1 {
                        let ok_msg = UserAuthPubKeyOkMsg { algo: algo, pub_key: pub_key_data }
                        {
                            err_4 = s.transport.write_packet(marshal(&ok_msg))
                            if err_4 != nil {
                                return (nil, err_4)
                            }
                        }
                        continue 'user_auth_loop
                    }
                    auth_err = candidate.result
                    pub_key_query_failures += 1
                    if pub_key_query_failures <= config.max_auth_tries {
                        auth_failures -= 1
                    }
                } else {
                    let (sig, mutable payload_2, mutable ok_2) = parse_signature(payload_1)
                    if not ok_2 or (payload_2.length() > 0) {
                        return (nil, parse_error(MSG_USER_AUTH_REQUEST))
                    }
                    if not slices::contains(algorithms_for_key_format(pub_key.type()), algo) {
                        auth_err = fmt::errorf("ssh: public key type %q not compatible with selected algorithm %q", pub_key.type(), algo)
                        break
                    }
                    if not slices::contains(config.public_key_auth_algorithms, sig.format) {
                        auth_err = fmt::errorf("ssh: algorithm %q not accepted", sig.format)
                        break
                    }
                    if not is_algo_compatible(algo, sig.format) {
                        auth_err = fmt::errorf("ssh: signature %q not compatible with selected algorithm %q", sig.format, algo)
                        break
                    }
                    let signed_data = build_data_signed_for_auth(session_id, user_auth_req, algo, pub_key_data)
                    let mutable pub_key_for_verify = pub_key
                    if no_touch_allowed(pub_key, candidate.perms) {
                        pub_key_for_verify = sk_key_without_up(pub_key)
                    }
                    {
                        let mutable err_6 = pub_key_for_verify.verify(signed_data, sig)
                        if err_6 != nil {
                            return (nil, err_6)
                        }
                    }
                    auth_err = candidate.result
                    perms = candidate.perms
                    if (auth_err == nil) and (config.verified_public_key_callback != nil) {
                        (perms, auth_err) = config.verified_public_key_callback(s, pub_key, perms, sig.format)
                    }
                }
            }
            "gssapi-with-mic" => {
                if not gssapi_with_mic_configured(auth_config.gssapi_with_mic_config) {
                    auth_err = errors::new("ssh: gssapi-with-mic auth not configured")
                    break
                }
                let gssapi_config = auth_config.gssapi_with_mic_config
                let (user_auth_request_gssapi, mutable err_7) = parse_gssapi_payload(user_auth_req.payload)
                if err_7 != nil {
                    return (nil, parse_error(MSG_USER_AUTH_REQUEST))
                }
                if user_auth_request_gssapi.n == 0 {
                    auth_err = fmt::errorf("ssh: Mechanism negotiation is not supported")
                    break
                }
                let mutable i: uint32 = 0
                let mutable present = false
                {
                    i = 0
                    while i < user_auth_request_gssapi.n {
                        if user_auth_request_gssapi.oids[i].equal(krb5_mesh) {
                            present = true
                            break
                        }
                        i += 1
                    }
                }
                if not present {
                    auth_err = fmt::errorf("ssh: GSSAPI authentication must use the Kerberos V5 mechanism")
                    break
                }
                {
                    let mutable err_8 = s.transport.write_packet(marshal(&UserAuthGSSAPIResponse { support_mech: krb5_oid }))
                    if err_8 != nil {
                        return (nil, err_8)
                    }
                }
                let (packet_1, _tmp_5) = s.transport.read_packet()
                err_7 = _tmp_5
                if err_7 != nil {
                    return (nil, err_7)
                }
                let user_auth_gssapi_token_req = &UserAuthGSSAPIToken {}
                {
                    let mutable err_9 = unmarshal(packet_1, user_auth_gssapi_token_req)
                    if err_9 != nil {
                        return (nil, err_9)
                    }
                }
                (auth_err, perms, err_7) = gss_exchange_token(gssapi_config, user_auth_gssapi_token_req.token, s, session_id, user_auth_req)
                if err_7 != nil {
                    return (nil, err_7)
                }
            }
            _ => {
                auth_err = fmt::errorf("ssh: unknown method %q", user_auth_req.method)
            }
        }
        if auth_err == nil {
            {
                let mutable err_10 = check_source_address_critical_option(s.remote_addr(), perms)
                if err_10 != nil {
                    auth_err = err_10
                }
            }
        }
        auth_errs = auth_errs.appending(auth_err)
        if config.auth_log_callback != nil {
            config.auth_log_callback(s, user_auth_req.method, auth_err)
        }
        let banner_err: &BannerError = nil
        if errors::as(auth_err, &banner_err) {
            if banner_err.message != "" {
                {
                    let mutable err_11 = s.send_auth_banner(banner_err.message)
                    if err_11 != nil {
                        return (nil, err_11)
                    }
                }
            }
        }
        if auth_err == nil {
            break 'user_auth_loop
        }
        let mutable failure_msg: UserAuthFailureMsg = UserAuthFailureMsg {}
        {
            let (partial_success, mutable ok_3) = try_as<&PartialSuccessError>(auth_err)
            if ok_3 {
                if perms != nil {
                    return (nil, errors::new("ssh: permissions must be nil when returning PartialSuccessError"))
                }
                partial_success_returned = true
                auth_config = partial_success.next
                cache = PubKeyCache {}
                failure_msg.partial_success = true
            } else {
                if (auth_failures > 0) or (user_auth_req.method != "none") or (none_auth_count != 1) {
                    auth_failures += 1
                }
                if (config.max_auth_tries > 0) and (auth_failures >= config.max_auth_tries) {
                    continue
                }
            }
        }
        if auth_config.password_callback != nil {
            failure_msg.methods = failure_msg.methods.appending("password")
        }
        if auth_config.public_key_callback != nil {
            failure_msg.methods = failure_msg.methods.appending("publickey")
        }
        if auth_config.keyboard_interactive_callback != nil {
            failure_msg.methods = failure_msg.methods.appending("keyboard-interactive")
        }
        if gssapi_with_mic_configured(auth_config.gssapi_with_mic_config) {
            failure_msg.methods = failure_msg.methods.appending("gssapi-with-mic")
        }
        if failure_msg.methods.length() == 0 {
            return (nil, errors::new("ssh: no authentication methods available"))
        }
        {
            let mutable err_12 = s.transport.write_packet(marshal(&failure_msg))
            if err_12 != nil {
                return (nil, err_12)
            }
        }
    }
    {
        let mutable err_13 = s.transport.write_packet(([byte]) { MSG_USER_AUTH_SUCCESS })
        if err_13 != nil {
            return (nil, err_13)
        }
    }
    return (perms, nil)
}

// sshClientKeyboardInteractive implements a ClientKeyboardInteractive by
// asking the client on the other side of a ServerConn.
struct SshClientKeyboardInteractive {
    private &Connection,
}

export function (c: &SshClientKeyboardInteractive).challenge(name: string, instruction: string, questions: [string], echos: [boolean]) -> ([string], Error) {
    let mutable answers: [string] = nil
    _ = answers
    let mutable err: Error = nil
    _ = err
    if questions.length() != echos.length() {
        return (nil, errors::new("ssh: echos and questions must have equal length"))
    }
    let mutable prompts: [byte] = nil
    for i in 0..<questions.length() {
        prompts = append_string(prompts, questions[i])
        prompts = append_bool(prompts, echos[i])
    }
    {
        let mutable err_1 = c.transport.write_packet(marshal(&UserAuthInfoRequestMsg { name: name, instruction: instruction, num_prompts: (questions.length() as uint32), prompts: prompts }))
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    let (mutable packet, _tmp) = c.transport.read_packet()
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    if packet[0] != MSG_USER_AUTH_INFO_RESPONSE {
        return (nil, unexpected_message_error(MSG_USER_AUTH_INFO_RESPONSE, packet[0]))
    }
    packet = packet[1..]
    let (n, _tmp_1, ok) = parse_uint32(packet)
    packet = _tmp_1
    if not ok or ((n as integer) != questions.length()) {
        return (nil, parse_error(MSG_USER_AUTH_INFO_RESPONSE))
    }
    {
        let mutable i_1 = (0 as uint32)
        while i_1 < n {
            let (ans, rest, ok_1) = parse_string(packet)
            if not ok_1 {
                return (nil, parse_error(MSG_USER_AUTH_INFO_RESPONSE))
            }
            answers = answers.appending((ans as string))
            packet = rest
            i_1 += 1
        }
    }
    if packet.length() != 0 {
        return (nil, errors::new("ssh: junk at end of message"))
    }
    return (answers, nil)
}
