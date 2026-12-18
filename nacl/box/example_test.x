module box_test

import crypto.rand as crypto_rand
import fmt
import io
import "golang.org/x/crypto/nacl/box"

export function example() {
    let (sender_public_key, sender_private_key, mutable err) = box::generate_key(crypto_rand::reader)
    if err != nil {
        panic(err)
    }
    let (recipient_public_key, recipient_private_key, _tmp) = box::generate_key(crypto_rand::reader)
    err = _tmp
    if err != nil {
        panic(err)
    }
    let nonce: [byte; 24] = ([byte; 24])::zero()
    {
        let (_, mutable err_1) = io::read_full(crypto_rand::reader, nonce[..])
        if err_1 != nil {
            panic(err_1)
        }
    }
    let msg = ("Alas, poor Yorick! I knew him, Horatio" as [byte])
    let encrypted = box::seal(nonce[..], msg, &nonce, recipient_public_key, sender_private_key)
    let decrypt_nonce: [byte; 24] = ([byte; 24])::zero()
    decrypt_nonce[..].copy_from(encrypted[..<24])
    let (decrypted, ok) = box::open(nil, encrypted[24..], &decrypt_nonce, sender_public_key, recipient_private_key)
    if not ok {
        panic("decryption error")
    }
    fmt::println((decrypted as string))
}

export function example_precompute() {
    let (sender_public_key, sender_private_key, mutable err) = box::generate_key(crypto_rand::reader)
    if err != nil {
        panic(err)
    }
    let (recipient_public_key, recipient_private_key, _tmp) = box::generate_key(crypto_rand::reader)
    err = _tmp
    if err != nil {
        panic(err)
    }
    let shared_encrypt_key = new(([byte; 32])::zero())
    box::precompute(shared_encrypt_key, recipient_public_key, sender_private_key)
    let nonce: [byte; 24] = ([byte; 24])::zero()
    {
        let (_, mutable err_1) = io::read_full(crypto_rand::reader, nonce[..])
        if err_1 != nil {
            panic(err_1)
        }
    }
    let msg = ("A fellow of infinite jest, of most excellent fancy" as [byte])
    let encrypted = box::seal_after_precomputation(nonce[..], msg, &nonce, shared_encrypt_key)
    let shared_decrypt_key: [byte; 32] = ([byte; 32])::zero()
    box::precompute(&shared_decrypt_key, sender_public_key, recipient_private_key)
    let decrypt_nonce: [byte; 24] = ([byte; 24])::zero()
    decrypt_nonce[..].copy_from(encrypted[..<24])
    let (decrypted, ok) = box::open_after_precomputation(nil, encrypted[24..], &decrypt_nonce, &shared_decrypt_key)
    if not ok {
        panic("decryption error")
    }
    fmt::println((decrypted as string))
}
