// SPDX-License-Identifier: ISC

//! Pure-Rust core for the Decred Passport Prime app.
//!
//! Kept free of KeyOS IPC and Slint dependencies so every cryptographic
//! derivation, airgap CBOR/UR codec, message signature, balance sanitizer, and
//! trustless transaction review rule is host-testable via `cargo test --lib`.

#![forbid(unsafe_code)]

pub mod protocol;
