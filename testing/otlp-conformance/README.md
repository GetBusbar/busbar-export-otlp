# OTLP collector conformance

Run as the `otlp` row of `testing/conformance/suites.tsv`, or invoke this suite's `run.sh` with
`CONFORMANCE_OUT` set to an output directory. Docker, Bash and the workspace's
Rust toolchain must be available. The command helper keeps a supervisor alive as
its process-group leader until cleanup on the suite's Linux/macOS hosts.

The subject driver is the private `conformance_driver::driver` test inside `busbar-export-otlp`; the suite builds and invokes it explicitly.
The suite builds it with `cargo test --lib --no-run --locked --release`, and builds
the checker with `cargo build --example otlp-check --locked --release` in the existing
plugin workspace. Both use that workspace's unchanged `Cargo.lock` and Git-pinned contract;
it creates no standalone package, copied lock or local contract patch. The normal
conformance wrapper supplies the same core pin as the plugin's dependency manifests.

`OTLP_CONFORMANCE_COMMAND_TIMEOUT_SECONDS` sets the harness command deadline in
positive whole seconds. Its default is the existing 60-second collector readiness
window; slow image pulls can use a larger value. Docker operations, telemetrygen
and the subject's network send run under this deadline. Negative curl requests also
use its connection and total timeouts. Readiness keeps its 60-second window and
one-second polling interval; collector flushing still waits two seconds and Docker
still receives its existing 20-second graceful-stop interval. Product delivery
deadlines are unchanged.

A timed-out command exits 124 and keeps its stdout/stderr. INT or TERM stops the
helper's own command process group and reaps its direct child. The suite's EXIT
cleanup removes containers and the network only by the exact names registered
before their creation, with bounded Docker calls and visible cleanup failures.
Collector stop/copy failures remain failures, and their logs stay in the output
directory beside the intact comparison and negative-control evidence.

`command_tests.rs` contains ordinary library tests for output/status preservation,
timeout and TERM cleanup, retained child pipes, and verdict escaping. `check.rs`
contains the independent span oracle and its ordinary regression tests. The
`otlp-check` example is a CLI sharing that oracle, with no ignored checker test.
These tests are separate from the real-collector suite and introduce no alternate
conformance verdict.

In protected native CI, the controller stages the exact image-pinned Collector
and telemetrygen binaries read-only at `/opt/busbar-conformance/otlp/`. The suite
runs them on the candidate's private loopback (4317/4318) and writes fresh signal
files beneath its output directory. It never opens a Docker socket or downloads
images in that mode. The same control, negative controls and subject comparison
apply; missing staged tools fail the required suite.
