module fallback

import testing

// BenchmarkInitTime benchmarks the time it takes to parse all certificates
// in this bundle, it corresponds to the init time of this package.
export function benchmark_init_time(b: &testing::B) {
    for _ in 0..<b.n {
        new_fallback_cert_pool()
    }
}
