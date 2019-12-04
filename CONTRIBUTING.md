# Contributing to openssl-kms-provider

Thank you for your interest in contributing to openssl-kms-provider!

## Development Setup

### Prerequisites

- Rust 1.65.0 or later
- OpenSSL 3.x development libraries
- AWS credentials (for integration tests)

### Building

```bash
# Build all crates
cargo build

# Build release version
cargo build --release
```

### Testing

```bash
# Run all unit tests
cargo test

# Run with verbose output
cargo test -- --nocapture
```

### Code Quality

Before submitting a pull request, please ensure:

1. **Code passes clippy**: `cargo clippy --all-targets -- -D warnings`
2. **Code is formatted**: `cargo fmt --all`
3. **All tests pass**: `cargo test`

### Pull Request Process

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Make your changes
4. Ensure code quality checks pass
5. Commit your changes (`git commit -m 'Add amazing feature'`)
6. Push to the branch (`git push origin feature/amazing-feature`)
7. Open a Pull Request

### Commit Messages

Please use clear, descriptive commit messages. Follow the [Conventional Commits](https://www.conventionalcommits.org/) specification when possible:

- `feat:` for new features
- `fix:` for bug fixes
- `docs:` for documentation changes
- `refactor:` for code refactoring
- `test:` for test additions/changes
- `ci:` for CI/CD changes

## Security

If you discover a security vulnerability, please do NOT open an issue. Email the maintainers directly.

## License

By contributing, you agree that your contributions will be licensed under the MIT License.
