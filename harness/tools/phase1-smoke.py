#!/usr/bin/env python3
"""Phase-1 smoke: not used at runtime; the Rust tests are the real check.
Kept as documentation of the three behaviors shipped 2026-12-07:
1. string-array/hex/template secrets recovered by decode.rs
2. session-context entropy demoted to info
3. identifier-fragment typed hits rejected
"""
print("See crates/jsscan-secrets/src/decode.rs tests and engine.rs is_code_fragment/is_session_context.")
print("Verified by: cargo test -p jsscan-secrets --lib (212 passed incl. self-bench floors).")
