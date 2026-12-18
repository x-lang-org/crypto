// Copyright 2019 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//x:build riscv64

module cpu

const CACHE_LINE_SIZE = 64

function init_options() {
    options = ([Option]) { Option { name: "fastmisaligned", feature: &riscv64.has_fast_misaligned }, Option { name: "c", feature: &riscv64.has_c }, Option { name: "v", feature: &riscv64.has_v }, Option { name: "zba", feature: &riscv64.has_zba }, Option { name: "zbb", feature: &riscv64.has_zbb }, Option { name: "zbs", feature: &riscv64.has_zbs }, Option { name: "zbc", feature: &riscv64.has_zbc }, Option { name: "zvbb", feature: &riscv64.has_zvbb }, Option { name: "zvbc", feature: &riscv64.has_zvbc }, Option { name: "zvkb", feature: &riscv64.has_zvkb }, Option { name: "zvkg", feature: &riscv64.has_zvkg }, Option { name: "zvkt", feature: &riscv64.has_zvkt }, Option { name: "zvkn", feature: &riscv64.has_zvkn }, Option { name: "zvknc", feature: &riscv64.has_zvknc }, Option { name: "zvkng", feature: &riscv64.has_zvkng }, Option { name: "zvks", feature: &riscv64.has_zvks }, Option { name: "zvksc", feature: &riscv64.has_zvksc }, Option { name: "zvksg", feature: &riscv64.has_zvksg } }
}
