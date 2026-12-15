# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.3] - 2026-12-13

### Security

- Updated the Rust dependencies bundled in the Python extension and refreshed
  the license notices shipped with the wheel and source distribution.

## [0.1.2] - 2026-11-19

### Fixed
- `LocalVault.default_requires_open(scope=None, *, path=None)` tells a vault that holds data, or whose state is unclear, from setup that was interrupted and left empty. It needs no credentials. maivn 2.8.1 uses it so that reading a thread no longer fails on leftover, empty vault setup; writes still open the vault normally.

## [0.1.1] - 2026-11-10

### Security
- `ExchangeVault.import_record` (and `MemoryBackend::import_record`/`hydrate_generation` in the Rust core) now refuse generation 0 with `VaultError`. A version-1 object carries generation 0, so trusting an imported generation 0 let such an object pass the rollback check.

## [0.1.0] - 2026-09-28

First public release, published for the maivn 2.0.0 SDK.

### Added
- Sealed local storage for private documents and redacted values, with the key held in the operating system keyring.
- abi3 wheels for CPython 3.10 and later on Linux x86_64 and aarch64, macOS x86_64 and arm64, and Windows x64, plus a source distribution.
