//! OpenSSL FFI bindings and helpers
//!
//! This module contains all OpenSSL-specific types, constants, and FFI declarations.
//! It provides a clean separation between OpenSSL internals and the KMS-specific logic.

pub mod constants;
pub mod params;
pub mod types;

// Re-export commonly used items
pub use constants::*;
pub use params::*;
pub use types::*;
