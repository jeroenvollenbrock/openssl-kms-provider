# Usage Example

This example shows how to link against and use the provider-helpers library from another crate.

## From Rust (via FFI)

If you need to call the provider-helpers functions from Rust, add it as a dependency:

```toml
[dependencies]
provider-helpers = { path = "../provider-helpers" }
```

The library provides complete Rust FFI bindings, so you can use them directly:

```rust
use provider_helpers::*;
use std::ptr;

// Example: Using the signature context
unsafe {
    let mut sig_ctx = OsslmSigCtx {
        md: ptr::null_mut(),
        mctx: ptr::null_mut(),
        mgf1: ptr::null_mut(),
        padding: 0,
        salt_len: 0,
        libctx: ptr::null_mut(),
    };

    // Initialize signature digest
    let mdname = b"SHA256\0".as_ptr() as *const i8;
    let result = osslm_signature_digest_init(
        &mut sig_ctx,
        mdname,
        ptr::null(),
    );

    // Update with data
    let data = b"Hello, World!";
    let result = osslm_signature_digest_update(
        &mut sig_ctx,
        data.as_ptr(),
        data.len(),
    );

    // Clean up
    osslm_signature_freectx(&mut sig_ctx);
}
```

All C functions and structures are now exposed through safe type definitions. See `src/lib.rs` for the complete FFI interface.

## Build System Integration

The provider-helpers library is automatically built when you build any crate that depends on it. The build.rs script:

1. Uses pkg-config to find OpenSSL 3.0+
2. Compiles rsa.c and signature.c with the appropriate flags
3. Creates a static library (libprovider_helpers.a)
4. Links it with your crate

## Platform Support

- **Linux**: Fully supported
- **macOS**: Fully supported
- **Windows**: Untested, may require additional porting for endian handling

## Dependencies

- OpenSSL 3.0 or later (libcrypto)
- C compiler with C99 support
- pkg-config (for finding OpenSSL)
