# Official Weaver evaluation

`otel-semconv-weaver` runs after `otlp` in the native conformance job. It requires
that invocation's passing Collector round-trip verdict and nonempty actual plugin
span capture. It checks every captured resource, span, event and link attribute
with official Weaver v0.28.0 (kind conformance, origin third-party).

THE GATING RUN is unmodified Weaver, built-in policies, `--fail-on violation`, an empty
`--config` (no advice policies, filters or overrides), against our PUBLISHED registry
busbar-semconv (origin ours) which depends on the unmodified official OpenTelemetry semantic
conventions v1.45.0 through Weaver's own registry manifest `dependencies`. report.json's
passed/total/failed are that run's entity counts and nothing else.

busbar-semconv is `registry/` (`manifest.yaml`, `busbar.yaml`), published unchanged by
busbar-release `publish semconv` (busbar-ci `publish-semconv-*`) to
`https://getbusbar.{dev,qa,com}/semconv/busbar/<version>/`. `busbar-semconv.pin` names the version and
every published file's SHA-256. This repository PRODUCES the registry, so its gate reads the
commit under test: the in-tree `registry/` files, copied into the work directory and held file by
file to that pin (the bytes this commit publishes; an edit without a new pinned version is refused),
never a fetched published copy, which would be circular before the first publication and stale after
an edit. The published manifest declares the official registry by schema URL
`https://opentelemetry.io/schemas/1.45.0` at the absolute, commit-pinned upstream archive
`https://github.com/open-telemetry/semantic-conventions/archive/fb30ca17193b551473b1f43c315482918ab6987c.tar.gz[model]`
(no relative paths). The rig prepares that registry itself before the first Weaver run: outside
protected CI it downloads the same commit's archive and verifies its SHA-256, under protected CI it
takes the controller's staged model directory. In the verified work copy only, it then rewrites the
manifest's `registry_path` to that local directory, so the control, negative and gating runs read
those bytes and Weaver downloads nothing. A mismatch or a missing staged registry fails the gate.
A changed registry file is a new version (the pin test refuses a source that differs from its pin),
never a republication; publishing an existing version with other bytes fails.

The official base registry alone is run once more as a DIAGNOSTIC (kind ours, origin ours,
never gating): it is reported only in report.json's separate `diagnostic` field and in the
evidence, never in passed/total. A diagnostic run that cannot complete is recorded there as
unavailable (its `error`) and never changes the gating verdict. The gating verdict passes only with
exit code zero, zero violation advice and zero violating entities; a report whose advice and entity
statistics disagree is refused.
The rig verifies the Weaver and semantic-conventions archives it downloads against pinned SHA-256
digests; the registry also names its exact commit. `assessment.json` records the registry digest only
when the rig verified the archive, and `controller-staged` otherwise.

The positive control is the registry's `service.name` string. The negative control
changes only its type to integer and must produce the official `type_mismatch`
violation; both run against the gating registry.
`--include-unreferenced` includes the official dependency's attribute definitions.
busbar-semconv does not establish standard OTel semantics for `busbar.*` fields.
Counts come from Weaver's own JSON statistics.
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
attribute. Additional `.original` suffixes (at most 16; a further copy of the
same bare key in one list is not sent) resolve an already occupied escape
name. This naming is part of the 1.6.0 exporter wire contract; OTLP round-trip
checks independently verify it for projected fields, full spans and events.

Primary sources:
- https://github.com/open-telemetry/weaver/tree/v0.28.0
- https://github.com/open-telemetry/weaver/blob/v0.28.0/src/registry/live_check.rs
- https://github.com/open-telemetry/weaver/blob/v0.28.0/crates/weaver_semconv/src/v2/manifest.rs (manifest `dependencies`)
- https://github.com/open-telemetry/semantic-conventions/tree/fb30ca17193b551473b1f43c315482918ab6987c

Protected native CI supplies the pinned Weaver executable and semantic-convention
model read-only under `/opt/busbar-conformance/weaver/{weaver,registry}`, and the
published busbar-semconv files under `/opt/busbar-conformance/weaver/busbar-semconv/<version>/`. With the
controller capability manifest present, provisioning is strictly offline and
missing staged inputs fail; the official live-check policy and controls are
unchanged.
