// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module acme

import crypto
import crypto.ecdsa
import crypto.hmac
import crypto.rand
import crypto.rsa
import crypto.sha256
import crypto.sha512 as _
import encoding.asn1
import encoding.base64
import encoding.json
import errors
import fmt
import math.big

// KeyID is the account key identity provided by a CA during registration.
export type KeyID = string

// noKeyID indicates that jwsEncodeJSON should compute and use JWK instead of a KID.
// See jwsEncodeJSON for details.
const NO_KEY_ID = ("" as KeyID)

// noPayload indicates jwsEncodeJSON will encode zero-length octet string
// in a JWS request. This is called POST-as-GET in RFC 8555 and is used to make
// authenticated GET requests via POSTing with an empty payload.
// See https://tools.ietf.org/html/rfc8555#section-6.3 for more details.
const NO_PAYLOAD = ""

// noNonce indicates that the nonce should be omitted from the protected header.
// See jwsEncodeJSON for details.
const NO_NONCE = ""

// jsonWebSignature can be easily serialized into a JWS following
// https://tools.ietf.org/html/rfc7515#section-3.2.
struct JsonWebSignature {
    export protected: string `json:"protected" xml:"Protected,xdefault"`,
    export payload: string `json:"payload" xml:"Payload,xdefault"`,
    export sig: string `json:"signature" xml:"Sig,xdefault"`,
}

// jwsEncodeJSON signs claimset using provided key and a nonce.
// The result is serialized in JSON format containing either kid or jwk
// fields based on the provided KeyID value.
//
// The claimset is marshalled using json.Marshal unless it is a string.
// In which case it is inserted directly into the message.
//
// If kid is non-empty, its quoted value is inserted in the protected header
// as "kid" field value. Otherwise, JWK is computed using jwkEncode and inserted
// as "jwk" field value. The "jwk" and "kid" fields are mutually exclusive.
//
// If nonce is non-empty, its quoted value is inserted in the protected header.
//
// See https://tools.ietf.org/html/rfc7515#section-7.
function jws_encode_json(claimset: any, key: crypto::Signer, kid: KeyID, nonce: string, url: string) -> ([byte], Error) {
    if key == nil {
        return (nil, errors::new("nil key"))
    }
    let (alg, sha) = jws_hasher(key.public())
    if (alg == "") or not sha.available() {
        return (nil, err_unsupported_key)
    }
    let mutable headers = struct { export alg: string `json:"alg" xml:"Alg,xdefault"`, export kid: string `json:"kid,omitempty" xml:"KID,xdefault"`, export jwk: json::RawMessage `json:"jwk,omitempty" xml:"JWK,xdefault"`, export nonce: string `json:"nonce,omitempty" xml:"Nonce,xdefault"`, export url: string `json:"url" xml:"URL,xdefault"` } { alg: alg, nonce: nonce, url: url }
    when kid is {
        NO_KEY_ID => {
            let (jwk, mutable err) = jwk_encode(key.public())
            if err != nil {
                return (nil, err)
            }
            headers.jwk = (jwk as json::RawMessage)
        }
        _ => {
            headers.kid = (kid as string)
        }
    }
    let (ph_json, mutable err_1) = json::marshal(headers)
    if err_1 != nil {
        return (nil, err_1)
    }
    let phead = base64::raw_url_encoding.encode_to_string(ph_json)
    let mutable payload: string = ""
    {
        let (val, ok) = try_as<string>(claimset)
        if ok {
            payload = val
        } else {
            let (cs, mutable err_2) = json::marshal(claimset)
            if err_2 != nil {
                return (nil, err_2)
            }
            payload = base64::raw_url_encoding.encode_to_string(cs)
        }
    }
    let (sig, _tmp) = jws_sign(key, sha, ((phead + "." + payload) as [byte]))
    err_1 = _tmp
    if err_1 != nil {
        return (nil, err_1)
    }
    let enc = JsonWebSignature { protected: phead, payload: payload, sig: base64::raw_url_encoding.encode_to_string(sig) }
    return json::marshal(&enc)
}

// jwsWithMAC creates and signs a JWS using the given key and the HS256
// algorithm. kid and url are included in the protected header. rawPayload
// should not be base64-URL-encoded.
function jws_with_mac(key: [byte], kid: string, url: string, raw_payload: [byte]) -> (&JsonWebSignature, Error) {
    if key.length() == 0 {
        return (nil, errors::new("acme: cannot sign JWS with an empty MAC key"))
    }
    let header = struct { export algorithm: string `json:"alg" xml:"Algorithm,xdefault"`, export kid: string `json:"kid" xml:"KID,xdefault"`, export url: string `json:"url,omitempty" xml:"URL,xdefault"` } { algorithm: "HS256", kid: kid, url: url }
    let (raw_protected, err) = json::marshal(header)
    if err != nil {
        return (nil, err)
    }
    let protected = base64::raw_url_encoding.encode_to_string(raw_protected)
    let payload = base64::raw_url_encoding.encode_to_string(raw_payload)
    let h = hmac::new(sha256::new, key)
    {
        let (_, err_1) = h.write(((protected + "." + payload) as [byte]))
        if err_1 != nil {
            return (nil, err_1)
        }
    }
    let mac = h.sum(nil)
    return (&JsonWebSignature { protected: protected, payload: payload, sig: base64::raw_url_encoding.encode_to_string(mac) }, nil)
}

// jwkEncode encodes public part of an RSA or ECDSA key into a JWK.
// The result is also suitable for creating a JWK thumbprint.
// https://tools.ietf.org/html/rfc7517
function jwk_encode(pub: crypto::PublicKey) -> (string, Error) {
    when pub is {
        &rsa::PublicKey as pub_1 => {
            let mutable n = pub_1.n
            let e = big::new_int((pub_1.e as int64))
            return (fmt::sprintf("{\"e\":\"%s\",\"kty\":\"RSA\",\"n\":\"%s\"}", base64::raw_url_encoding.encode_to_string(e.bytes()), base64::raw_url_encoding.encode_to_string(n.bytes())), nil)
        }
        &ecdsa::PublicKey as pub_1 => {
            let p = pub_1.curve.params()
            let mutable n_1 = p.bit_size / 8
            if (p.bit_size % 8) != 0 {
                n_1 += 1
            }
            let mutable x = pub_1.x.bytes()
            if n_1 > x.length() {
                x = ([byte])::with_length(n_1 - x.length()).extend(x)
            }
            let mutable y = pub_1.y.bytes()
            if n_1 > y.length() {
                y = ([byte])::with_length(n_1 - y.length()).extend(y)
            }
            return (fmt::sprintf("{\"crv\":\"%s\",\"kty\":\"EC\",\"x\":\"%s\",\"y\":\"%s\"}", p.name, base64::raw_url_encoding.encode_to_string(x), base64::raw_url_encoding.encode_to_string(y)), nil)
        }
    }
    return ("", err_unsupported_key)
}

// jwsSign signs the payload using the given key.
function jws_sign(key: crypto::Signer, hash: crypto::Hash, payload: [byte]) -> ([byte], Error) {
    when key.public() is {
        &rsa::PublicKey => {
            return crypto::sign_message(key, rand::reader, payload, hash)
        }
        &ecdsa::PublicKey as pub => {
            let (sig_asn1, err) = crypto::sign_message(key, rand::reader, payload, hash)
            if err != nil {
                return (nil, err)
            }
            let rs: struct { export r: &big::Int `json:"R" xml:"R,xdefault"`, export s: &big::Int `json:"S" xml:"S,xdefault"` } = struct { export r: &big::Int `json:"R" xml:"R,xdefault"`, export s: &big::Int `json:"S" xml:"S,xdefault"` } {}
            {
                let (_, err_1) = asn1::unmarshal(sig_asn1, &rs)
                if err_1 != nil {
                    return (nil, err_1)
                }
            }
            let (rb, sb) = (rs.r.bytes(), rs.s.bytes())
            let mutable size = pub.params().bit_size / 8
            if (size % 8) > 0 {
                size += 1
            }
            let sig = ([byte])::with_length(size * 2)
            sig[size - rb.length()..].copy_from(rb)
            sig[(size * 2) - sb.length()..].copy_from(sb)
            return (sig, nil)
        }
    }
    return (nil, err_unsupported_key)
}

// jwsHasher indicates suitable JWS algorithm name and a hash function
// to use for signing a digest with the provided key.
// It returns ("", 0) if the key is not supported.
function jws_hasher(pub: crypto::PublicKey) -> (string, crypto::Hash) {
    when pub is {
        &rsa::PublicKey => {
            return ("RS256", crypto::SHA256)
        }
        &ecdsa::PublicKey as pub_1 => {
            when pub_1.params().name is {
                "P-256" => {
                    return ("ES256", crypto::SHA256)
                }
                "P-384" => {
                    return ("ES384", crypto::SHA384)
                }
                "P-521" => {
                    return ("ES512", crypto::SHA512)
                }
            }
        }
    }
    return ("", 0)
}

// JWKThumbprint creates a JWK thumbprint out of pub
// as specified in https://tools.ietf.org/html/rfc7638.
export function jwk_thumbprint(pub: crypto::PublicKey) -> (string, Error) {
    let (jwk, err) = jwk_encode(pub)
    if err != nil {
        return ("", err)
    }
    let b = sha256::sum256((jwk as [byte]))
    return (base64::raw_url_encoding.encode_to_string(b[..]), nil)
}
