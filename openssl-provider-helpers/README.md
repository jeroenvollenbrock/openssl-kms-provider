# openssl-provider-helpers

A C library providing helper functions for OpenSSL 3.x providers.

## Overview

This library implements functionality that OpenSSL 3.x providers need but that OpenSSL doesn't export directly. It provides essential routines for RSA padding, digest handling, and signature context management that are required when building custom providers.

## Credits

This code is based on the work of **James Bottomley** from his [openssl_tpm2_engine](https://git.kernel.org/pub/scm/linux/kernel/git/jejb/openssl_tpm2_engine.git/) project.

For an excellent guide on converting OpenSSL engines to providers, see James's blog post:  
**[Converting Engines to OpenSSL 3 Providers](https://blog.hansenpartnership.com/converting-engines-to-openssl-3-providers/)**

## Features

### RSA Operations
- **Digest to Sign Conversion**: Converts digests to RSA DigestInfo ASN.1 structures
- **Signature Padding**: Implements PKCS#1 v1.5 and PSS padding schemes
- **OAEP Unpadding**: Implements RSA OAEP decryption padding removal

### Signature Context Management
- **Digest Operations**: Initialize, update, and finalize digest operations
- **Context Management**: Duplicate and free signature contexts
- **Parameter Handling**: Get and set signature parameters (padding modes, MGF1, salt length, etc.)

## Requirements

- OpenSSL 3.0 or later
- C compiler with C99 support

## Building

The C code is compiled automatically via the `build.rs` script using the `cc` crate.

## API

See `include/provider-helpers.h` for the full API documentation.

### Key Functions

- `osslm_rsa_digest_to_sign()` - Convert digest to RSA DigestInfo format
- `osslm_rsa_signature_pad()` - Apply RSA signature padding
- `osslm_rsa_unpad_oaep()` - Remove OAEP padding from RSA decryption
- `osslm_signature_digest_init/update/final()` - Digest operation helpers
- `osslm_signature_set_params/get_params()` - Parameter management

## License

MIT License

Copyright (C) 2023 James Bottomley <James.Bottomley@HansenPartnership.com>
