// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package bcrypt implements Provos and Mazières's bcrypt adaptive hashing
// algorithm. See http://www.usenix.org/event/usenix99/provos/provos.pdf

module bcrypt

import crypto.rand
import crypto.subtle
import errors
import fmt
import io
import strconv
import "golang.org/x/crypto/blowfish"

export const MIN_COST: integer = 4
export const MAX_COST: integer = 31
export const DEFAULT_COST: integer = 10

// The error returned from CompareHashAndPassword when a password and hash do
// not match.
export let err_mismatched_hash_and_password = errors::new("crypto/bcrypt: hashedPassword is not the hash of the given password")

// The error returned from CompareHashAndPassword when a hash is too short to
// be a bcrypt hash.
export let err_hash_too_short = errors::new("crypto/bcrypt: hashedSecret too short to be a bcrypted password")

// The error returned from CompareHashAndPassword when a hash was created with
// a bcrypt algorithm newer than this implementation.
export type HashVersionTooNewError = byte

export function (hv: HashVersionTooNewError).error() -> string {
    return fmt::sprintf("crypto/bcrypt: bcrypt algorithm version '%c' requested is newer than current version '%c'", (hv as byte), MAJOR_VERSION)
}

// The error returned from CompareHashAndPassword when a hash starts with something other than '$'
export type InvalidHashPrefixError = byte

export function (ih: InvalidHashPrefixError).error() -> string {
    return fmt::sprintf("crypto/bcrypt: bcrypt hashes must start with '$', but hashedSecret started with '%c'", (ih as byte))
}

export type InvalidCostError = integer

export function (ic: InvalidCostError).error() -> string {
    return fmt::sprintf("crypto/bcrypt: cost %d is outside allowed inclusive range %d..%d", (ic as integer), MIN_COST, MAX_COST)
}

const MAJOR_VERSION = '2'
const MINOR_VERSION = 'a'
const MAX_SALT_SIZE = 16
const MAX_CRYPTED_HASH_SIZE = 23
const ENCODED_SALT_SIZE = 22
const ENCODED_HASH_SIZE = 31
const MIN_HASH_SIZE = 59

// magicCipherData is an IV for the 64 Blowfish encryption calls in
// bcrypt(). It's the string "OrpheanBeholderScryDoubt" in big-endian bytes.
let magic_cipher_data = ([byte]) { 0x4f, 0x72, 0x70, 0x68, 0x65, 0x61, 0x6e, 0x42, 0x65, 0x68, 0x6f, 0x6c, 0x64, 0x65, 0x72, 0x53, 0x63, 0x72, 0x79, 0x44, 0x6f, 0x75, 0x62, 0x74 }

struct Hashed {
    hash_field: [byte],
    salt: [byte],
    cost: integer,
    major: byte,
    minor: byte,
}

// ErrPasswordTooLong is returned when the password passed to
// GenerateFromPassword is too long (i.e. > 72 bytes).
export let err_password_too_long = errors::new("bcrypt: password length exceeds 72 bytes")

// GenerateFromPassword returns the bcrypt hash of the password at the given
// cost. If the cost given is less than MinCost, the cost will be set to
// DefaultCost, instead. Use CompareHashAndPassword, as defined in this package,
// to compare the returned hashed password with its cleartext version.
// GenerateFromPassword does not accept passwords longer than 72 bytes, which
// is the longest password bcrypt will operate on.
export function generate_from_password(password: [byte], cost_1: integer) -> ([byte], Error) {
    if password.length() > 72 {
        return (nil, err_password_too_long)
    }
    let (p, err) = new_from_password(password, cost_1)
    if err != nil {
        return (nil, err)
    }
    return (p.hash(), nil)
}

// CompareHashAndPassword compares a bcrypt hashed password with its possible
// plaintext equivalent. Returns nil on success, or an error on failure.
export function compare_hash_and_password(hashed_password: [byte], password: [byte]) -> Error {
    let (p, mutable err) = new_from_hash(hashed_password)
    if err != nil {
        return err
    }
    let (other_hash, _tmp) = bcrypt(password, p.cost, p.salt)
    err = _tmp
    if err != nil {
        return err
    }
    let other_p = &Hashed { hash_field: other_hash, salt: p.salt, cost: p.cost, major: p.major, minor: p.minor }
    if subtle::constant_time_compare(p.hash(), other_p.hash()) == 1 {
        return nil
    }
    return err_mismatched_hash_and_password
}

// Cost returns the hashing cost used to create the given hashed
// password. When, in the future, the hashing cost of a password system needs
// to be increased in order to adjust for greater computational power, this
// function allows one to establish which passwords need to be updated.
export function cost(hashed_password: [byte]) -> (integer, Error) {
    let (p, err) = new_from_hash(hashed_password)
    if err != nil {
        return (0, err)
    }
    return (p.cost, nil)
}

function new_from_password(password: [byte], mutable cost_1: integer) -> (&Hashed, Error) {
    if cost_1 < MIN_COST {
        cost_1 = DEFAULT_COST
    }
    let mutable p = &Hashed {}
    p.major = MAJOR_VERSION
    p.minor = MINOR_VERSION
    let mutable err = check_cost(cost_1)
    if err != nil {
        return (nil, err)
    }
    p.cost = cost_1
    let unencoded_salt = ([byte])::with_length(MAX_SALT_SIZE)
    (_, err) = io::read_full(rand::reader, unencoded_salt)
    if err != nil {
        return (nil, err)
    }
    p.salt = base64_encode(unencoded_salt)
    let (hash, _tmp) = bcrypt(password, p.cost, p.salt)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    p.hash_field = hash
    return (p, err)
}

function new_from_hash(mutable hashed_secret: [byte]) -> (&Hashed, Error) {
    if hashed_secret.length() < MIN_HASH_SIZE {
        return (nil, err_hash_too_short)
    }
    let mutable p = &Hashed {}
    let (mutable n, mutable err) = p.decode_version(hashed_secret)
    if err != nil {
        return (nil, err)
    }
    hashed_secret = hashed_secret[n..]
    (n, err) = p.decode_cost(hashed_secret)
    if err != nil {
        return (nil, err)
    }
    hashed_secret = hashed_secret[n..]
    p.salt = ([byte])::with_length_and_capacity(ENCODED_SALT_SIZE, ENCODED_SALT_SIZE + 2)
    p.salt.copy_from(hashed_secret[..<ENCODED_SALT_SIZE])
    hashed_secret = hashed_secret[ENCODED_SALT_SIZE..]
    p.hash_field = ([byte])::with_length(hashed_secret.length())
    p.hash_field.copy_from(hashed_secret)
    return (p, nil)
}

function bcrypt(password: [byte], cost_1: integer, salt: [byte]) -> ([byte], Error) {
    let cipher_data = ([byte])::with_length(magic_cipher_data.length())
    cipher_data.copy_from(magic_cipher_data)
    let (c, err) = expensive_blowfish_setup(password, (cost_1 as uint32), salt)
    if err != nil {
        return (nil, err)
    }
    {
        let mutable i = 0
        while i < 24 {
            {
                let mutable j = 0
                while j < 64 {
                    c.encrypt(cipher_data[i..<i + 8], cipher_data[i..<i + 8])
                    j += 1
                }
            }
            i += 8
        }
    }
    let hsh = base64_encode(cipher_data[..<MAX_CRYPTED_HASH_SIZE])
    return (hsh, nil)
}

function expensive_blowfish_setup(key: [byte], cost_1: uint32, salt: [byte]) -> (&blowfish::Cipher, Error) {
    let (csalt, mutable err) = base64_decode(salt)
    if err != nil {
        return (nil, err)
    }
    let ckey = key[..<key.length()].with_max_capacity(key.length()).appending(0)
    let (c, _tmp) = blowfish::new_salted_cipher(ckey, csalt)
    err = _tmp
    if err != nil {
        return (nil, err)
    }
    let mutable i: uint64 = 0
    let mutable rounds: uint64 = 0
    rounds = 1 << cost_1
    {
        i = 0
        while i < rounds {
            blowfish::expand_key(ckey, c)
            blowfish::expand_key(csalt, c)
            i += 1
        }
    }
    return (c, nil)
}

export function (p: &Hashed).hash() -> [byte] {
    let mutable arr = ([byte])::with_length(60)
    arr[0] = '$'
    arr[1] = p.major
    let mutable n = 2
    if p.minor != 0 {
        arr[2] = p.minor
        n = 3
    }
    arr[n] = '$'
    n += 1
    arr[n..].copy_from((fmt::sprintf("%02d", p.cost) as [byte]))
    n += 2
    arr[n] = '$'
    n += 1
    arr[n..].copy_from(p.salt)
    n += ENCODED_SALT_SIZE
    arr[n..].copy_from(p.hash_field)
    n += ENCODED_HASH_SIZE
    return arr[..<n]
}

function (mutable p: &Hashed).decode_version(sbytes: [byte]) -> (integer, Error) {
    if sbytes[0] != '$' {
        return (-1, (sbytes[0] as InvalidHashPrefixError))
    }
    if sbytes[1] > MAJOR_VERSION {
        return (-1, (sbytes[1] as HashVersionTooNewError))
    }
    p.major = sbytes[1]
    let mutable n = 3
    if sbytes[2] != '$' {
        p.minor = sbytes[2]
        n += 1
    }
    return (n, nil)
}

// sbytes should begin where decodeVersion left off.
function (mutable p: &Hashed).decode_cost(sbytes: [byte]) -> (integer, Error) {
    let (cost_1, mutable err) = strconv::atoi((sbytes[0..<2] as string))
    if err != nil {
        return (-1, err)
    }
    err = check_cost(cost_1)
    if err != nil {
        return (-1, err)
    }
    p.cost = cost_1
    return (3, nil)
}

export function (p: &Hashed).string() -> string {
    return fmt::sprintf("&{hash: %#v, salt: %#v, cost: %d, major: %c, minor: %c}", (p.hash_field as string), p.salt, p.cost, p.major, p.minor)
}

function check_cost(cost_1: integer) -> Error {
    if (cost_1 < MIN_COST) or (cost_1 > MAX_COST) {
        return (cost_1 as InvalidCostError)
    }
    return nil
}
