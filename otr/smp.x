// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// This file implements the Socialist Millionaires Protocol as described in
// http://www.cypherpunks.ca/otr/Protocol-v2-3.1.0.html. The protocol
// specification is required in order to understand this code and, where
// possible, the variable names in the code match up with the spec.

module otr

import bytes
import crypto.sha256
import errors
import hash
import math.big

type SmpFailure = string

export function (s: SmpFailure).error() -> string {
    return (s as string)
}

let smp_failure_error = ("otr: SMP protocol failed" as SmpFailure)

let smp_secret_missing_error = ("otr: mutual secret needed" as SmpFailure)

const SMP_VERSION = 1

const SMP_STATE1 = 0
const SMP_STATE2 = 1
const SMP_STATE3 = 2
const SMP_STATE4 = 3

struct SmpState {
    state: integer,
    a2: &big::Int,
    a3: &big::Int,
    b2: &big::Int,
    b3: &big::Int,
    pb: &big::Int,
    qb: &big::Int,
    g2a: &big::Int,
    g3a: &big::Int,
    g2: &big::Int,
    g3: &big::Int,
    g3b: &big::Int,
    papb: &big::Int,
    qaqb: &big::Int,
    ra: &big::Int,
    saved: &Tlv,
    secret: &big::Int,
    question: string,
}

function (mutable c: &Conversation).start_smp(question: string) -> [Tlv] {
    let mutable tlvs: [Tlv] = nil
    _ = tlvs
    if c.smp.state != SMP_STATE1 {
        tlvs = tlvs.appending(c.generate_smp_abort())
    }
    tlvs = tlvs.appending(c.generate_smp1(question))
    c.smp.question = ""
    c.smp.state = SMP_STATE2
    return tlvs
}

function (mutable c: &Conversation).reset_smp() {
    c.smp.state = SMP_STATE1
    c.smp.secret = nil
    c.smp.question = ""
}

function (mutable c: &Conversation).process_smp(in: Tlv) -> (Tlv, boolean, Error) {
    let mutable out: Tlv = Tlv {}
    _ = out
    let mutable complete: boolean = false
    _ = complete
    let mutable err: Error = nil
    _ = err
    let mutable data = in.data
    when in.typ is {
        TLV_TYPE_SMP_ABORT => {
            if c.smp.state != SMP_STATE1 {
                err = smp_failure_error
            }
            c.reset_smp()
            return (out, complete, err)
        }
        TLV_TYPE_SMP1_WITH_QUESTION => {
            let nul_pos = bytes::index_byte(data, 0)
            if nul_pos == -1 {
                err = errors::new("otr: SMP message with question didn't contain a NUL byte")
                return (out, complete, err)
            }
            c.smp.question = (data[..<nul_pos] as string)
            data = data[nul_pos + 1..]
        }
    }
    let (num_mp_is, _tmp, mutable ok) = get_u32(data)
    data = _tmp
    if not ok or (num_mp_is > 20) {
        err = errors::new("otr: corrupt SMP message")
        return (out, complete, err)
    }
    let mutable mpis = ([&big::Int])::with_length(num_mp_is)
    for i in 0..<mpis.length() {
        let mutable ok_1: boolean = false
        (mpis[i], data, ok_1) = get_mpi(data)
        if not ok_1 {
            err = errors::new("otr: corrupt SMP message")
            return (out, complete, err)
        }
    }
    when in.typ is {
        TLV_TYPE_SMP1 | TLV_TYPE_SMP1_WITH_QUESTION => {
            if c.smp.state != SMP_STATE1 {
                c.reset_smp()
                out = c.generate_smp_abort()
                return (out, complete, err)
            }
            if c.smp.secret == nil {
                err = smp_secret_missing_error
                return (out, complete, err)
            }
            {
                err = c.process_smp1(mpis)
                if err != nil {
                    return (out, complete, err)
                }
            }
            c.smp.state = SMP_STATE3
            out = c.generate_smp2()
        }
        TLV_TYPE_SMP2 => {
            if c.smp.state != SMP_STATE2 {
                c.reset_smp()
                out = c.generate_smp_abort()
                return (out, complete, err)
            }
            {
                (out, err) = c.process_smp2(mpis)
                if err != nil {
                    out = c.generate_smp_abort()
                    return (out, complete, err)
                }
            }
            c.smp.state = SMP_STATE4
        }
        TLV_TYPE_SMP3 => {
            if c.smp.state != SMP_STATE3 {
                c.reset_smp()
                out = c.generate_smp_abort()
                return (out, complete, err)
            }
            {
                (out, err) = c.process_smp3(mpis)
                if err != nil {
                    return (out, complete, err)
                }
            }
            c.smp.state = SMP_STATE1
            c.smp.secret = nil
            complete = true
        }
        TLV_TYPE_SMP4 => {
            if c.smp.state != SMP_STATE4 {
                c.reset_smp()
                out = c.generate_smp_abort()
                return (out, complete, err)
            }
            {
                err = c.process_smp4(mpis)
                if err != nil {
                    out = c.generate_smp_abort()
                    return (out, complete, err)
                }
            }
            c.smp.state = SMP_STATE1
            c.smp.secret = nil
            complete = true
        }
        _ => {
            panic("unknown SMP message")
        }
    }
    return (out, complete, err)
}

function (mutable c: &Conversation).calc_smp_secret(mutual_secret: [byte], we_started: boolean) {
    let h = sha256::new()
    h.write(([byte]) { SMP_VERSION })
    if we_started {
        h.write(c.private_key.PublicKey.fingerprint())
        h.write(c.their_public_key.fingerprint())
    } else {
        h.write(c.their_public_key.fingerprint())
        h.write(c.private_key.PublicKey.fingerprint())
    }
    h.write(c.ssid[..])
    h.write(mutual_secret)
    c.smp.secret = (&big::Int {}).set_bytes(h.sum(nil))
}

function (mutable c: &Conversation).generate_smp1(question: string) -> Tlv {
    let rand_buf: [byte; 16] = ([byte; 16])::zero()
    c.smp.a2 = c.rand_mpi(rand_buf[..])
    c.smp.a3 = c.rand_mpi(rand_buf[..])
    let g2a = (&big::Int {}).exp(g, c.smp.a2, p)
    let g3a = (&big::Int {}).exp(g, c.smp.a3, p)
    let h = sha256::new()
    let r2 = c.rand_mpi(rand_buf[..])
    let r = (&big::Int {}).exp(g, r2, p)
    let c2 = (&big::Int {}).set_bytes(hash_mp_is(h, 1, r))
    let d2 = (&big::Int {}).mul(c.smp.a2, c2)
    d2.sub(r2, d2)
    d2.mod(d2, q)
    if d2.sign() < 0 {
        d2.add(d2, q)
    }
    let r3 = c.rand_mpi(rand_buf[..])
    r.exp(g, r3, p)
    let c3 = (&big::Int {}).set_bytes(hash_mp_is(h, 2, r))
    let d3 = (&big::Int {}).mul(c.smp.a3, c3)
    d3.sub(r3, d3)
    d3.mod(d3, q)
    if d3.sign() < 0 {
        d3.add(d3, q)
    }
    let mutable ret: Tlv = Tlv {}
    if question.length() > 0 {
        ret.typ = TLV_TYPE_SMP1_WITH_QUESTION
        ret.data = ret.data.extend(question)
        ret.data = ret.data.appending(0)
    } else {
        ret.typ = TLV_TYPE_SMP1
    }
    ret.data = append_u32(ret.data, 6)
    ret.data = append_mp_is(ret.data, g2a, c2, d2, g3a, c3, d3)
    return ret
}

function (mutable c: &Conversation).process_smp1(mpis: [&big::Int]) -> Error {
    if mpis.length() != 6 {
        return errors::new("otr: incorrect number of arguments in SMP1 message")
    }
    let g2a = mpis[0]
    let c2 = mpis[1]
    let d2 = mpis[2]
    let g3a = mpis[3]
    let c3 = mpis[4]
    let d3 = mpis[5]
    let h = sha256::new()
    let r = (&big::Int {}).exp(g, d2, p)
    let s = (&big::Int {}).exp(g2a, c2, p)
    r.mul(r, s)
    r.mod(r, p)
    let t = (&big::Int {}).set_bytes(hash_mp_is(h, 1, r))
    if c2.cmp(t) != 0 {
        return errors::new("otr: ZKP c2 incorrect in SMP1 message")
    }
    r.exp(g, d3, p)
    s.exp(g3a, c3, p)
    r.mul(r, s)
    r.mod(r, p)
    t.set_bytes(hash_mp_is(h, 2, r))
    if c3.cmp(t) != 0 {
        return errors::new("otr: ZKP c3 incorrect in SMP1 message")
    }
    c.smp.g2a = g2a
    c.smp.g3a = g3a
    return nil
}

function (mutable c: &Conversation).generate_smp2() -> Tlv {
    let rand_buf: [byte; 16] = ([byte; 16])::zero()
    let b2 = c.rand_mpi(rand_buf[..])
    c.smp.b3 = c.rand_mpi(rand_buf[..])
    let r2 = c.rand_mpi(rand_buf[..])
    let r3 = c.rand_mpi(rand_buf[..])
    let r4 = c.rand_mpi(rand_buf[..])
    let r5 = c.rand_mpi(rand_buf[..])
    let r6 = c.rand_mpi(rand_buf[..])
    let g2b = (&big::Int {}).exp(g, b2, p)
    let g3b = (&big::Int {}).exp(g, c.smp.b3, p)
    let r = (&big::Int {}).exp(g, r2, p)
    let h = sha256::new()
    let c2 = (&big::Int {}).set_bytes(hash_mp_is(h, 3, r))
    let d2 = (&big::Int {}).mul(b2, c2)
    d2.sub(r2, d2)
    d2.mod(d2, q)
    if d2.sign() < 0 {
        d2.add(d2, q)
    }
    r.exp(g, r3, p)
    let c3 = (&big::Int {}).set_bytes(hash_mp_is(h, 4, r))
    let d3 = (&big::Int {}).mul(c.smp.b3, c3)
    d3.sub(r3, d3)
    d3.mod(d3, q)
    if d3.sign() < 0 {
        d3.add(d3, q)
    }
    c.smp.g2 = (&big::Int {}).exp(c.smp.g2a, b2, p)
    c.smp.g3 = (&big::Int {}).exp(c.smp.g3a, c.smp.b3, p)
    c.smp.pb = (&big::Int {}).exp(c.smp.g3, r4, p)
    c.smp.qb = (&big::Int {}).exp(g, r4, p)
    r.exp(c.smp.g2, c.smp.secret, p)
    c.smp.qb.mul(c.smp.qb, r)
    c.smp.qb.mod(c.smp.qb, p)
    let s = &big::Int {}
    s.exp(c.smp.g2, r6, p)
    r.exp(g, r5, p)
    s.mul(r, s)
    s.mod(s, p)
    r.exp(c.smp.g3, r5, p)
    let cp = (&big::Int {}).set_bytes(hash_mp_is(h, 5, r, s))
    s.mul(r4, cp)
    r.sub(r5, s)
    let d5 = (&big::Int {}).mod(r, q)
    if d5.sign() < 0 {
        d5.add(d5, q)
    }
    s.mul(c.smp.secret, cp)
    r.sub(r6, s)
    let d6 = (&big::Int {}).mod(r, q)
    if d6.sign() < 0 {
        d6.add(d6, q)
    }
    let mutable ret: Tlv = Tlv {}
    ret.typ = TLV_TYPE_SMP2
    ret.data = append_u32(ret.data, 11)
    ret.data = append_mp_is(ret.data, g2b, c2, d2, g3b, c3, d3, c.smp.pb, c.smp.qb, cp, d5, d6)
    return ret
}

function (mutable c: &Conversation).process_smp2(mpis: [&big::Int]) -> (Tlv, Error) {
    let mutable out: Tlv = Tlv {}
    _ = out
    let mutable err: Error = nil
    _ = err
    if mpis.length() != 11 {
        err = errors::new("otr: incorrect number of arguments in SMP2 message")
        return (out, err)
    }
    let g2b = mpis[0]
    let c2 = mpis[1]
    let d2 = mpis[2]
    let g3b = mpis[3]
    let c3 = mpis[4]
    let d3 = mpis[5]
    let pb = mpis[6]
    let qb = mpis[7]
    let cp = mpis[8]
    let mutable d5 = mpis[9]
    let mutable d6 = mpis[10]
    let h = sha256::new()
    let r = (&big::Int {}).exp(g, d2, p)
    let s = (&big::Int {}).exp(g2b, c2, p)
    r.mul(r, s)
    r.mod(r, p)
    s.set_bytes(hash_mp_is(h, 3, r))
    if c2.cmp(s) != 0 {
        err = errors::new("otr: ZKP c2 failed in SMP2 message")
        return (out, err)
    }
    r.exp(g, d3, p)
    s.exp(g3b, c3, p)
    r.mul(r, s)
    r.mod(r, p)
    s.set_bytes(hash_mp_is(h, 4, r))
    if c3.cmp(s) != 0 {
        err = errors::new("otr: ZKP c3 failed in SMP2 message")
        return (out, err)
    }
    c.smp.g2 = (&big::Int {}).exp(g2b, c.smp.a2, p)
    c.smp.g3 = (&big::Int {}).exp(g3b, c.smp.a3, p)
    r.exp(g, d5, p)
    s.exp(c.smp.g2, d6, p)
    r.mul(r, s)
    s.exp(qb, cp, p)
    r.mul(r, s)
    r.mod(r, p)
    s.exp(c.smp.g3, d5, p)
    let t = (&big::Int {}).exp(pb, cp, p)
    s.mul(s, t)
    s.mod(s, p)
    t.set_bytes(hash_mp_is(h, 5, s, r))
    if cp.cmp(t) != 0 {
        err = errors::new("otr: ZKP cP failed in SMP2 message")
        return (out, err)
    }
    let rand_buf: [byte; 16] = ([byte; 16])::zero()
    let r4 = c.rand_mpi(rand_buf[..])
    let r5 = c.rand_mpi(rand_buf[..])
    let r6 = c.rand_mpi(rand_buf[..])
    let r7 = c.rand_mpi(rand_buf[..])
    let pa = (&big::Int {}).exp(c.smp.g3, r4, p)
    r.exp(c.smp.g2, c.smp.secret, p)
    let qa = (&big::Int {}).exp(g, r4, p)
    qa.mul(qa, r)
    qa.mod(qa, p)
    r.exp(g, r5, p)
    s.exp(c.smp.g2, r6, p)
    r.mul(r, s)
    r.mod(r, p)
    s.exp(c.smp.g3, r5, p)
    cp.set_bytes(hash_mp_is(h, 6, s, r))
    r.mul(r4, cp)
    d5 = (&big::Int {}).sub(r5, r)
    d5.mod(d5, q)
    if d5.sign() < 0 {
        d5.add(d5, q)
    }
    r.mul(c.smp.secret, cp)
    d6 = (&big::Int {}).sub(r6, r)
    d6.mod(d6, q)
    if d6.sign() < 0 {
        d6.add(d6, q)
    }
    r.mod_inverse(qb, p)
    let qaqb = (&big::Int {}).mul(qa, r)
    qaqb.mod(qaqb, p)
    let ra = (&big::Int {}).exp(qaqb, c.smp.a3, p)
    r.exp(qaqb, r7, p)
    s.exp(g, r7, p)
    let cr = (&big::Int {}).set_bytes(hash_mp_is(h, 7, s, r))
    r.mul(c.smp.a3, cr)
    let d7 = (&big::Int {}).sub(r7, r)
    d7.mod(d7, q)
    if d7.sign() < 0 {
        d7.add(d7, q)
    }
    c.smp.g3b = g3b
    c.smp.qaqb = qaqb
    r.mod_inverse(pb, p)
    c.smp.papb = (&big::Int {}).mul(pa, r)
    c.smp.papb.mod(c.smp.papb, p)
    c.smp.ra = ra
    out.typ = TLV_TYPE_SMP3
    out.data = append_u32(out.data, 8)
    out.data = append_mp_is(out.data, pa, qa, cp, d5, d6, ra, cr, d7)
    return (out, err)
}

function (c: &Conversation).process_smp3(mpis: [&big::Int]) -> (Tlv, Error) {
    let mutable out: Tlv = Tlv {}
    _ = out
    let mutable err: Error = nil
    _ = err
    if mpis.length() != 8 {
        err = errors::new("otr: incorrect number of arguments in SMP3 message")
        return (out, err)
    }
    let pa = mpis[0]
    let qa = mpis[1]
    let cp = mpis[2]
    let d5 = mpis[3]
    let d6 = mpis[4]
    let ra = mpis[5]
    let mutable cr = mpis[6]
    let mutable d7 = mpis[7]
    let h = sha256::new()
    let r = (&big::Int {}).exp(g, d5, p)
    let s = (&big::Int {}).exp(c.smp.g2, d6, p)
    r.mul(r, s)
    s.exp(qa, cp, p)
    r.mul(r, s)
    r.mod(r, p)
    s.exp(c.smp.g3, d5, p)
    let t = (&big::Int {}).exp(pa, cp, p)
    s.mul(s, t)
    s.mod(s, p)
    t.set_bytes(hash_mp_is(h, 6, s, r))
    if t.cmp(cp) != 0 {
        err = errors::new("otr: ZKP cP failed in SMP3 message")
        return (out, err)
    }
    r.mod_inverse(c.smp.qb, p)
    let qaqb = (&big::Int {}).mul(qa, r)
    qaqb.mod(qaqb, p)
    r.exp(qaqb, d7, p)
    s.exp(ra, cr, p)
    r.mul(r, s)
    r.mod(r, p)
    s.exp(g, d7, p)
    t.exp(c.smp.g3a, cr, p)
    s.mul(s, t)
    s.mod(s, p)
    t.set_bytes(hash_mp_is(h, 7, s, r))
    if t.cmp(cr) != 0 {
        err = errors::new("otr: ZKP cR failed in SMP3 message")
        return (out, err)
    }
    let rand_buf: [byte; 16] = ([byte; 16])::zero()
    let r7 = c.rand_mpi(rand_buf[..])
    let rb = (&big::Int {}).exp(qaqb, c.smp.b3, p)
    r.exp(qaqb, r7, p)
    s.exp(g, r7, p)
    cr = (&big::Int {}).set_bytes(hash_mp_is(h, 8, s, r))
    r.mul(c.smp.b3, cr)
    d7 = (&big::Int {}).sub(r7, r)
    d7.mod(d7, q)
    if d7.sign() < 0 {
        d7.add(d7, q)
    }
    out.typ = TLV_TYPE_SMP4
    out.data = append_u32(out.data, 3)
    out.data = append_mp_is(out.data, rb, cr, d7)
    r.mod_inverse(c.smp.pb, p)
    r.mul(pa, r)
    r.mod(r, p)
    s.exp(ra, c.smp.b3, p)
    if r.cmp(s) != 0 {
        err = smp_failure_error
    }
    return (out, err)
}

function (c: &Conversation).process_smp4(mpis: [&big::Int]) -> Error {
    if mpis.length() != 3 {
        return errors::new("otr: incorrect number of arguments in SMP4 message")
    }
    let rb = mpis[0]
    let cr = mpis[1]
    let d7 = mpis[2]
    let h = sha256::new()
    let r = (&big::Int {}).exp(c.smp.qaqb, d7, p)
    let s = (&big::Int {}).exp(rb, cr, p)
    r.mul(r, s)
    r.mod(r, p)
    s.exp(g, d7, p)
    let t = (&big::Int {}).exp(c.smp.g3b, cr, p)
    s.mul(s, t)
    s.mod(s, p)
    t.set_bytes(hash_mp_is(h, 8, s, r))
    if t.cmp(cr) != 0 {
        return errors::new("otr: ZKP cR failed in SMP4 message")
    }
    r.exp(rb, c.smp.a3, p)
    if r.cmp(c.smp.papb) != 0 {
        return smp_failure_error
    }
    return nil
}

function (c: &Conversation).generate_smp_abort() -> Tlv {
    return Tlv { typ: TLV_TYPE_SMP_ABORT }
}

function hash_mp_is(mutable h: hash::Hash, magic: byte, mpis: [&big::Int]...) -> [byte] {
    if h != nil {
        h.reset()
    } else {
        h = sha256::new()
    }
    h.write(([byte]) { magic })
    for mpi in mpis {
        h.write(append_mpi(nil, mpi))
    }
    return h.sum(nil)
}
