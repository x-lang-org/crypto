// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module agent

import bytes
import crypto.rand
import crypto.subtle
import errors
import fmt
import sync
import time
import "golang.org/x/crypto/ssh"

struct PrivKey {
    signer: ssh::Signer,
    comment: string,
    expire: &time::Time,
}

struct Keyring {
    mu: sync::Mutex,
    keys: [PrivKey],
    locked: boolean,
    passphrase: [byte],
}

let err_locked = errors::new("agent: locked")

// NewKeyring returns an Agent that holds keys in memory.  It is safe for
// concurrent use by multiple goroutines.
//
// The returned Agent only supports the "lifetime" constraint.
export function new_keyring() -> Agent {
    return &Keyring {}
}

// RemoveAll removes all identities.
export function (mutable r: &Keyring).remove_all() -> Error {
    r.mu.lock()
    defer r.mu.unlock()
    if r.locked {
        return err_locked
    }
    r.keys = nil
    return nil
}

// removeLocked does the actual key removal. The caller must already be holding the
// keyring mutex.
function (mutable r: &Keyring).remove_locked(want: [byte]) -> Error {
    let mutable found = false
    {
        let mutable i = 0
        while i < r.keys.length() {
            if bytes::equal(r.keys[i].signer.public_key().marshal(), want) {
                found = true
                r.keys[i] = r.keys[r.keys.length() - 1]
                r.keys = r.keys[..<r.keys.length() - 1]
                continue
            } else {
                i += 1
            }
        }
    }
    if not found {
        return errors::new("agent: key not found")
    }
    return nil
}

// Remove removes all identities with the given public key.
export function (r: &Keyring).remove(key: ssh::PublicKey) -> Error {
    r.mu.lock()
    defer r.mu.unlock()
    if r.locked {
        return err_locked
    }
    return r.remove_locked(key.marshal())
}

// Lock locks the agent. Sign and Remove will fail, and List will return an empty list.
export function (mutable r: &Keyring).lock(passphrase: [byte]) -> Error {
    r.mu.lock()
    defer r.mu.unlock()
    if r.locked {
        return err_locked
    }
    r.locked = true
    r.passphrase = passphrase
    return nil
}

// Unlock undoes the effect of Lock
export function (mutable r: &Keyring).unlock(passphrase: [byte]) -> Error {
    r.mu.lock()
    defer r.mu.unlock()
    if not r.locked {
        return errors::new("agent: not locked")
    }
    if subtle::constant_time_compare(passphrase, r.passphrase) != 1 {
        return fmt::errorf("agent: incorrect passphrase")
    }
    r.locked = false
    r.passphrase = nil
    return nil
}

// expireKeysLocked removes expired keys from the keyring. If a key was added
// with a lifetimesecs constraint and seconds >= lifetimesecs seconds have
// elapsed, it is removed. The caller *must* be holding the keyring mutex.
function (r: &Keyring).expire_keys_locked() {
    for k in r.keys {
        if (k.expire != nil) and time::now().after(*k.expire) {
            r.remove_locked(k.signer.public_key().marshal())
        }
    }
}

// List returns the identities known to the agent.
export function (r: &Keyring).list() -> ([&Key], Error) {
    r.mu.lock()
    defer r.mu.unlock()
    if r.locked {
        return (nil, nil)
    }
    r.expire_keys_locked()
    let mutable ids: [&Key] = nil
    for k in r.keys {
        let pub = k.signer.public_key()
        ids = ids.appending(&Key { format: pub.type(), blob: pub.marshal(), comment: k.comment })
    }
    return (ids, nil)
}

// Add adds a private key to the keyring. If a certificate is given, that
// certificate is added as public key.
//
// Add returns an error if key contains ConstraintExtensions or
// ConfirmBeforeUse.
export function (mutable r: &Keyring).add(key: AddedKey) -> Error {
    r.mu.lock()
    defer r.mu.unlock()
    if r.locked {
        return err_locked
    }
    if key.confirm_before_use {
        return errors::new("agent: confirm before use constraint is not supported")
    }
    if key.constraint_extensions.length() > 0 {
        return errors::new("agent: constraint extensions are present but not supported")
    }
    let (mutable signer, mutable err) = ssh::new_signer_from_key(key.private_key)
    if err != nil {
        return err
    }
    {
        let cert = key.certificate
        if cert != nil {
            (signer, err) = ssh::new_cert_signer(cert, signer)
            if err != nil {
                return err
            }
        }
    }
    let mutable p = PrivKey { signer: signer, comment: key.comment }
    if key.lifetime_secs > 0 {
        let t = time::now().add((key.lifetime_secs as time::Duration) * time::SECOND)
        p.expire = &t
    }
    for (idx, k) in r.keys {
        if bytes::equal(k.signer.public_key().marshal(), p.signer.public_key().marshal()) {
            r.keys[idx] = p
            return nil
        }
    }
    r.keys = r.keys.appending(p)
    return nil
}

// Sign returns a signature for the data.
export function (r: &Keyring).sign(key: ssh::PublicKey, data: [byte]) -> (&ssh::Signature, Error) {
    return r.sign_with_flags(key, data, 0)
}

export function (r: &Keyring).sign_with_flags(key: ssh::PublicKey, data: [byte], flags: SignatureFlags) -> (&ssh::Signature, Error) {
    r.mu.lock()
    defer r.mu.unlock()
    if r.locked {
        return (nil, err_locked)
    }
    r.expire_keys_locked()
    let wanted = key.marshal()
    for k in r.keys {
        if bytes::equal(k.signer.public_key().marshal(), wanted) {
            if flags == 0 {
                return k.signer.sign(rand::reader, data)
            } else {
                {
                    let (algorithm_signer, ok) = try_as<ssh::AlgorithmSigner>(k.signer)
                    if not ok {
                        return (nil, fmt::errorf("agent: signature does not support non-default signature algorithm: %T", k.signer))
                    } else {
                        let mutable algorithm: string = ""
                        when flags is {
                            SIGNATURE_FLAG_RSA_SHA256 => {
                                algorithm = ssh::KEY_ALGO_RSASHA256
                            }
                            SIGNATURE_FLAG_RSA_SHA512 => {
                                algorithm = ssh::KEY_ALGO_RSASHA512
                            }
                            _ => {
                                return (nil, fmt::errorf("agent: unsupported signature flags: %d", flags))
                            }
                        }
                        return algorithm_signer.sign_with_algorithm(rand::reader, data, algorithm)
                    }
                }
            }
        }
    }
    return (nil, errors::new("not found"))
}

// Signers returns signers for all the known keys.
export function (r: &Keyring).signers() -> ([ssh::Signer], Error) {
    r.mu.lock()
    defer r.mu.unlock()
    if r.locked {
        return (nil, err_locked)
    }
    r.expire_keys_locked()
    let mutable s = ([ssh::Signer])::with_capacity(r.keys.length())
    for k in r.keys {
        s = s.appending(k.signer)
    }
    return (s, nil)
}

// The keyring does not support any extensions
export function (r: &Keyring).extension(extension_type: string, contents: [byte]) -> ([byte], Error) {
    return (nil, err_extension_unsupported)
}
