// Copyright 2022 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build loong64

module cpu

const CACHE_LINE_SIZE = 64

// Bit fields for CPUCFG registers, Related reference documents:
// https://loongson.github.io/LoongArch-Documentation/LoongArch-Vol1-EN.html#_cpucfg
// CPUCFG1 bits
const CPUCFG1_CRC32 = 1 << 25
// CPUCFG2 bits
const CPUCFG2_LAM_BH = 1 << 27
const CPUCFG2_LAMCAS = 1 << 28
const CPUCFG2_LLACQ_SCREL = 1 << 29
const CPUCFG2_SCQ = 1 << 30
// CPUCFG3 bits
const CPUCFG3_DBAR_HINTS = 1 << 17

function init_options() {
    options = ([Option]) { Option { name: "lsx", feature: &loong64.has_lsx }, Option { name: "lasx", feature: &loong64.has_lasx }, Option { name: "crc32", feature: &loong64.has_crc32 }, Option { name: "lam_bh", feature: &loong64.has_lam_bh }, Option { name: "lamcas", feature: &loong64.has_lamcas }, Option { name: "llacq_screl", feature: &loong64.has_llacq_screl }, Option { name: "scq", feature: &loong64.has_scq }, Option { name: "dbar_hints", feature: &loong64.has_dbar_hints } }
    let cfg1 = get_cpucfg(1)
    let cfg2 = get_cpucfg(2)
    let cfg3 = get_cpucfg(3)
    loong64.has_crc32 = cfg_is_set(cfg1, CPUCFG1_CRC32)
    loong64.has_lamcas = cfg_is_set(cfg2, CPUCFG2_LAMCAS)
    loong64.has_lam_bh = cfg_is_set(cfg2, CPUCFG2_LAM_BH)
    loong64.has_llacq_screl = cfg_is_set(cfg2, CPUCFG2_LLACQ_SCREL)
    loong64.has_scq = cfg_is_set(cfg2, CPUCFG2_SCQ)
    loong64.has_dbar_hints = cfg_is_set(cfg3, CPUCFG3_DBAR_HINTS)
}

extern function get_cpucfg(reg: uint32) -> uint32

function cfg_is_set(cfg: uint32, val: uint32) -> boolean {
    return (cfg & val) != 0
}
