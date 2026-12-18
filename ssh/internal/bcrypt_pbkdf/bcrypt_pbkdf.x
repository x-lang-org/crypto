// Copyright 2014 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package bcrypt_pbkdf implements bcrypt_pbkdf(3) from OpenBSD.
//
// See https://flak.tedunangst.com/post/bcrypt-pbkdf and
// https://cvsweb.openbsd.org/cgi-bin/cvsweb/src/lib/libutil/bcrypt_pbkdf.c.

module bcrypt_pbkdf

import crypto.sha512
import errors
import "golang.org/x/crypto/blowfish"

const BLOCK_SIZE = 32

// Key derives a key from the password, salt and rounds count, returning a
// []byte of length keyLen that can be used as cryptographic key.
export function key(password: [byte], salt: [byte], rounds: integer, key_len: integer) -> ([byte], Error) {
    if rounds < 1 {
        return (nil, errors::new("bcrypt_pbkdf: number of rounds is too small"))
    }
    if password.length() == 0 {
        return (nil, errors::new("bcrypt_pbkdf: empty password"))
    }
    if (salt.length() == 0) or (salt.length() > (1 << 20)) {
        return (nil, errors::new("bcrypt_pbkdf: bad salt length"))
    }
    if key_len > 1024 {
        return (nil, errors::new("bcrypt_pbkdf: keyLen is too large"))
    }
    let num_blocks = ((key_len + BLOCK_SIZE) - 1) / BLOCK_SIZE
    let mutable key_1 = ([byte])::with_length(num_blocks * BLOCK_SIZE)
    let h = sha512::new()
    h.write(password)
    let shapass = h.sum(nil)
    let shasalt = ([byte])::with_capacity(sha512::SIZE)
    let (mutable cnt, tmp) = (([byte])::with_length(4), ([byte])::with_length(BLOCK_SIZE))
    {
        let mutable block = 1
        while block <= num_blocks {
            h.reset()
            h.write(salt)
            cnt[0] = ((block >> 24) as byte)
            cnt[1] = ((block >> 16) as byte)
            cnt[2] = ((block >> 8) as byte)
            cnt[3] = (block as byte)
            h.write(cnt)
            bcrypt_hash(tmp, shapass, h.sum(shasalt))
            let mutable out = ([byte])::with_length(BLOCK_SIZE)
            out.copy_from(tmp)
            {
                let mutable i = 2
                while i <= rounds {
                    h.reset()
                    h.write(tmp)
                    bcrypt_hash(tmp, shapass, h.sum(shasalt))
                    {
                        let mutable j = 0
                        while j < out.length() {
                            out[j] ^= tmp[j]
                            j += 1
                        }
                    }
                    i += 1
                }
            }
            for (i_1, v) in out {
                key_1[(i_1 * num_blocks) + (block - 1)] = v
            }
            block += 1
        }
    }
    return (key_1[..<key_len], nil)
}

let magic = ("OxychromaticBlowfishSwatDynamite" as [byte])

function bcrypt_hash(mutable out: [byte], shapass: [byte], shasalt: [byte]) {
    let (c, err) = blowfish::new_salted_cipher(shapass, shasalt)
    if err != nil {
        panic(err)
    }
    {
        let mutable i = 0
        while i < 64 {
            blowfish::expand_key(shasalt, c)
            blowfish::expand_key(shapass, c)
            i += 1
        }
    }
    out.copy_from(magic)
    {
        let mutable i_1 = 0
        while i_1 < 32 {
            {
                let mutable j = 0
                while j < 64 {
                    c.encrypt(out[i_1..<i_1 + 8], out[i_1..<i_1 + 8])
                    j += 1
                }
            }
            i_1 += 8
        }
    }
    {
        let mutable i_2 = 0
        while i_2 < 32 {
            (out[i_2 + 3], out[i_2 + 2], out[i_2 + 1], out[i_2]) = (out[i_2], out[i_2 + 1], out[i_2 + 2], out[i_2 + 3])
            i_2 += 4
        }
    }
}
