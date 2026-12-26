# tests

keep wire vectors with the protocol. exercise HTTP, storage, cancellation and
recovery at the service boundary with synthetic accounts and isolated services.
never send real messages or start a real login in tests.

run cargo fmt --all --check, cargo clippy --locked --workspace --all-targets
-- -D warnings and cargo test --locked --workspace at the end of a change.
use git bisect to isolate regressions when needed.
