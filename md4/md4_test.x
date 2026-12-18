// Copyright 2009 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

module md4

import fmt
import io
import testing

struct Md4Test {
    out: string,
    in: string,
}

let golden = ([Md4Test]) { Md4Test { out: "31d6cfe0d16ae931b73c59d7e0c089c0", in: "" }, Md4Test { out: "bde52cb31de33e46245e05fbdbd6fb24", in: "a" }, Md4Test { out: "ec388dd78999dfc7cf4632465693b6bf", in: "ab" }, Md4Test { out: "a448017aaf21d8525fc10ae87aa6729d", in: "abc" }, Md4Test { out: "41decd8f579255c5200f86a4bb3ba740", in: "abcd" }, Md4Test { out: "9803f4a34e8eb14f96adba49064a0c41", in: "abcde" }, Md4Test { out: "804e7f1c2586e50b49ac65db5b645131", in: "abcdef" }, Md4Test { out: "752f4adfe53d1da0241b5bc216d098fc", in: "abcdefg" }, Md4Test { out: "ad9daf8d49d81988590a6f0e745d15dd", in: "abcdefgh" }, Md4Test { out: "1e4e28b05464316b56402b3815ed2dfd", in: "abcdefghi" }, Md4Test { out: "dc959c6f5d6f9e04e4380777cc964b3d", in: "abcdefghij" }, Md4Test { out: "1b5701e265778898ef7de5623bbe7cc0", in: "Discard medicine more than two years old." }, Md4Test { out: "d7f087e090fe7ad4a01cb59dacc9a572", in: "He who has a shady past knows that nice guys finish last." }, Md4Test { out: "a6f8fd6df617c72837592fc3570595c9", in: "I wouldn't marry him with a ten foot pole." }, Md4Test { out: "c92a84a9526da8abc240c05d6b1a1ce0", in: "Free! Free!/A trip/to Mars/for 900/empty jars/Burma Shave" }, Md4Test { out: "f6013160c4dcb00847069fee3bb09803", in: "The days of the digital watch are numbered.  -Tom Stoppard" }, Md4Test { out: "2c3bb64f50b9107ed57640fe94bec09f", in: "Nepal premier won't resign." }, Md4Test { out: "45b7d8a32c7806f2f7f897332774d6e4", in: "For every action there is an equal and opposite government program." }, Md4Test { out: "b5b4f9026b175c62d7654bdc3a1cd438", in: "His money is twice tainted: 'taint yours and 'taint mine." }, Md4Test { out: "caf44e80f2c20ce19b5ba1cab766e7bd", in: "There is no reason for any individual to have a computer in their home. -Ken Olsen, 1977" }, Md4Test { out: "191fae6707f496aa54a6bce9f2ecf74d", in: "It's a tiny change to the code and not completely disgusting. - Bob Manchek" }, Md4Test { out: "9ddc753e7a4ccee6081cd1b45b23a834", in: "size:  a.out:  bad magic" }, Md4Test { out: "8d050f55b1cadb9323474564be08a521", in: "The major problem is with sendmail.  -Mark Horton" }, Md4Test { out: "ad6e2587f74c3e3cc19146f6127fa2e3", in: "Give me a rock, paper and scissors and I will move the world.  CCFestoon" }, Md4Test { out: "1d616d60a5fabe85589c3f1566ca7fca", in: "If the enemy is within range, then so are you." }, Md4Test { out: "aec3326a4f496a2ced65a1963f84577f", in: "It's well we cannot hear the screams/That we create in others' dreams." }, Md4Test { out: "77b4fd762d6b9245e61c50bf6ebf118b", in: "You remind me of a TV show, but that's all right: I watch it anyway." }, Md4Test { out: "e8f48c726bae5e516f6ddb1a4fe62438", in: "C is as portable as Stonehedge!!" }, Md4Test { out: "a3a84366e7219e887423b01f9be7166e", in: "Even if I could be Shakespeare, I think I should still choose to be Faraday. - A. Huxley" }, Md4Test { out: "a6b7aa35157e984ef5d9b7f32e5fbb52", in: "The fugacity of a constituent in a mixture of gases at a given temperature is proportional to its mole fraction.  Lewis-Randall Rule" }, Md4Test { out: "75661f0545955f8f9abeeb17845f3fd6", in: "How can you write a big system without C++?  -Paul Glick" } }

export function test_golden(t: &testing::T) {
    {
        let mutable i = 0
        while i < golden.length() {
            let g = golden[i]
            let c = new()
            {
                let mutable j = 0
                while j < 3 {
                    if j < 2 {
                        io::write_string(c, g.in)
                    } else {
                        io::write_string(c, g.in[0..<g.in.length() / 2])
                        c.sum(nil)
                        io::write_string(c, g.in[g.in.length() / 2..])
                    }
                    let s = fmt::sprintf("%x", c.sum(nil))
                    if s != g.out {
                        t.fatalf("md4[%d](%s) = %s want %s", j, g.in, s, g.out)
                    }
                    c.reset()
                    j += 1
                }
            }
            i += 1
        }
    }
}
