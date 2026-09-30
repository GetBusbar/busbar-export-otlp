# Contributing to busbar-export-otlp

Thanks for your interest in improving `busbar-export-otlp`.

## Ground rules

- Be respectful and constructive in all project spaces (see
  [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)).
- By contributing, you agree your contributions are licensed under the project's
  [Apache-2.0](LICENSE) license.
- Security issues go through [SECURITY.md](SECURITY.md), **not** public issues.

## Layout

Every busbar plugin repo has the same skeleton. This one is a two-crate Cargo workspace: `export-otlp/` holds the plugin's logic and `export-otlp-plugin/` is the thin `cdylib` that packages it as a droppable `kind: export` plugin. busbar itself is a git dependency
pinned by the `engine-green` tag that `.busbar-ref` names; the exact commit is the one recorded in
`Cargo.lock`, which `--locked` builds hold to. The CI, release, dependency and lint configuration
are rendered by `busbar-release plugin heal` from the fleet template (example-private/busbar-release
`template/`), [busbar's plugin registry](https://github.com/GetBusbar/busbar/blob/main/plugins.yaml)
and busbar's dependency policy (`fleet/deps.toml` and the root `[workspace.dependencies]`
at the pin); change them there, not here.

## This repo tests itself against busbar

Internal CI tests against the busbar commit recorded in `Cargo.lock` for the `.busbar-ref` tag. It
runs formatting, strict Clippy, dependency checks and this repository's ordinary Rust tests. The SDK
export suite admits the linked plugin header through the public plugin loader and drives it through
the registry. The release build uses `--features dropped-in` to enable the entry symbol in the
packaged cdylib.

Keep product assertions in this repository and retain negative cases that distinguish refused
inputs and failed operations. Configure any real service backends and existing test-only features
in this repository's registry entry.

The plugin keeps its own `Cargo.lock`. Heal seeds its resolution from busbar's lock at the pin;
this does not make the two complete dependency graphs or every resolved version identical.

## Before you open a pull request

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --release --locked -p busbar-export-otlp-plugin --lib --features dropped-in
cargo test --release --workspace --locked
```

The README's Tests section names any live backend the full suite needs. Add or update
tests for any behavior change, and update the README when you change behavior or
config. Keep commits focused and describe what changed, why, and how it was verified.
