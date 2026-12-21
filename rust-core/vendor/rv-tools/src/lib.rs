//! RV-Tools (`rv`) — independent, std-only reverse-engineering toolkit.
//!
//! The library exposes every subsystem used by the `rv` binary. No
//! subsystem shells out to an external tool: all parsing, decoding,
//! encoding, assembly and signing code lives in this crate.

pub mod apk;
pub mod axml;
pub mod binary;
pub mod cli;
pub mod core;
pub mod decompiler;
pub mod dex;
pub mod error;
pub mod mcp;
pub mod resources;
pub mod signer;
pub mod smali;

pub use error::{Result, RvError};
