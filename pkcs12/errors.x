// Copyright 2015 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module pkcs12

import errors

// ErrDecryption represents a failure to decrypt the input.
export let err_decryption = errors::new("pkcs12: decryption error, incorrect padding")
// ErrIncorrectPassword is returned when an incorrect password is detected.
// Usually, P12/PFX data is signed to be able to verify the password.
export let err_incorrect_password = errors::new("pkcs12: decryption password incorrect")

// NotImplementedError indicates that the input is not currently supported.
export type NotImplementedError = string

export function (e: NotImplementedError).error() -> string {
    return "pkcs12: " + (e as string)
}
