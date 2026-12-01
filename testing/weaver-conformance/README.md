# Official Weaver evaluation

`otel-semconv-weaver` runs after `otlp` in the native conformance job. It requires
that invocation's passing Collector round-trip verdict and nonempty actual plugin
span capture. It checks every captured resource, span, event and link attribute
with official Weaver v0.28.0 and OpenTelemetry semantic conventions v1.45.0,
The gating verdict is the unmodified base registry alone; the separately declared Busbar custom registry in `registry/busbar.yaml` is evaluated and reported as a separate result with origin `ours`, never gating.
Both archives are pinned by SHA-256; the registry also names its exact commit.

The positive control is the registry's `service.name` string. The negative control
changes only its type to integer and must produce the official `type_mismatch`
violation. The subject uses unmodified official policies and `--fail-on violation`.
`--include-unreferenced` includes the official dependency's attribute definitions.
The combined-registry (`subject`, origin `ours`) result does not gate and does not
establish standard OTel semantics for `busbar.*` fields. Base-registry violations, including
those on custom attributes, stay violations. Counts come from Weaver's own JSON statistics.
No finding filters or severity overrides are used. All improvements/information
remain in the retained report. Missing captures, failed prior OTLP checks, incomplete
reports, missing controls and actual violations exit nonzero and fail CI.

This is a sample-based trace/extension evaluation, not certification or full
instrumentation coverage. The exporter has no metrics/logs path. Weaver's JSON
sample form does not associate resources/scopes with individual spans; scope
attributes are therefore checked individually. This does not qualify semantic
requirements that depend on those associations. OTLP wire round-trip/field
preservation remains the separate `otlp` suite's responsibility.

Raw official reports, unchanged converted samples, source capture digest and the
assessment are written under `CONFORMANCE_OUT/evidence`. These are synthetic
fixture samples, not production telemetry. The full evaluation runs in CI.
The suite command is `bash testing/weaver-conformance/run.sh`. The evaluation is the Rust rig
`rig.rs`, compiled into busbar-export-otlp's test target with the workspace lock (as the collector
driver is) and run as its ignored `weaver_rig::weaver_conformance` test. Targeted local rig tests:
`cargo test -p busbar-export-otlp --lib weaver_rig`.

Outside protected CI the rig downloads both archives over HTTPS only (curl; `xz` decompresses
the Weaver release) and verifies each SHA-256 pin before opening it. Every member of the
decompressed tar stream is then listed and the archive is refused unless all members are regular
files or directories with relative, normal-component paths totalling at most 512 MiB (pax global
headers are metadata and never unpacked). Symlinks, hard links, devices, FIFOs, absolute paths and
`..` components refuse the whole archive before anything is extracted. Only then is a fresh
directory created and the members unpacked into it, confined to it, without ownership,
setuid/setgid/sticky bits, group/world write or extended attributes.

The exporter places bare projected/tracing attribute keys in `busbar.*`; qualified
standard/custom keys keep their names. All values retain their original types.
When a caller supplies both `pool` and `busbar.pool`, the bare key becomes
`busbar.original.706f6f6c` (UTF-8 hex of `pool`) instead of overwriting the other
attribute. Additional `.original` suffixes resolve an already occupied escape
name. This naming is part of the 1.6.0 exporter wire contract; OTLP round-trip
checks independently verify it for projected fields, full spans and events.

Primary sources:
- https://github.com/open-telemetry/weaver/tree/v0.28.0
- https://github.com/open-telemetry/weaver/blob/v0.28.0/src/registry/live_check.rs
- https://github.com/open-telemetry/semantic-conventions/tree/fb30ca17193b551473b1f43c315482918ab6987c

Protected native CI supplies the pinned Weaver executable and semantic-convention
model read-only under `/opt/busbar-conformance/weaver/{weaver,registry}`. With the
controller capability manifest present, provisioning is strictly offline and
missing staged inputs fail; the official live-check policy and controls are
unchanged.
