# Contributing to netlatch

Contributions are welcome. Every pull request must preserve `#![forbid(unsafe_code)]`,
`#![deny(missing_docs)]`, zero production panics (`unwrap`/`expect`/`panic` denied),
MSRV `1.88`, and zero external dependencies in `netlatch-ip`.

## Local verification gates

```sh
cargo fmt --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo deny check
cargo +nightly miri test -p netlatch-ip
cargo kani -p netlatch-ip
```

By contributing, you agree that your contributions will be licensed under the
same dual `MIT OR Apache-2.0` license (see [`LICENSE-MIT`](LICENSE-MIT),
[`LICENSE-APACHE`](LICENSE-APACHE), and [`NOTICE`](NOTICE)).
