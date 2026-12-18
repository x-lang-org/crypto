// Copyright 2016 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build !amd64 || !gc || purego

module chacha20poly1305

function (c: &Chacha20poly1305).seal_1(dst: [byte], nonce: [byte], plaintext: [byte], additional_data: [byte]) -> [byte] {
    return c.seal_generic(dst, nonce, plaintext, additional_data)
}

function (c: &Chacha20poly1305).open_1(dst: [byte], nonce: [byte], ciphertext: [byte], additional_data: [byte]) -> ([byte], Error) {
    return c.open_generic(dst, nonce, ciphertext, additional_data)
}
