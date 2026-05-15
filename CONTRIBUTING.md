# Contributing to Oversight

First off, thank you for considering contributing to Oversight! We welcome contributions from everyone.

## Development Setup

1. Fork and clone the repository.
2. Ensure you have the Rust toolchain installed (`cargo`).
3. Run `cargo build` to verify the workspace compiles.
4. Run `cargo test` to execute the unit tests.

## Pull Request Process

1. Ensure any new features are covered by tests.
2. Update the `README.md` with details of changes to the interface, this includes new environment variables, exposed ports, useful file locations, and container parameters.
3. Once your PR is submitted, it will be reviewed by the maintainers. We may request changes or suggest alternative approaches.
4. Ensure your code is formatted with `cargo fmt`.

## Code of Conduct

Please note that this project is released with a Contributor Code of Conduct. By participating in this project you agree to abide by its terms.

## Reporting Bugs

Please use the provided Issue templates to report bugs or request features. When reporting a bug, ensure you include:
- Windows version
- Rust version (`rustc --version`)
- Exact steps to reproduce the behavior
- Any relevant logs from `C:\ThreatHunt_Artifacts\logs`
