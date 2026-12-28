# busbar-export-otlp

[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Busbar](https://img.shields.io/badge/busbar-1.6.0-0A66C2)](https://getbusbar.com)
[![Plugin kind](https://img.shields.io/badge/kind-export-2ea043)](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md)

OTLP/HTTP trace exporter for Busbar: a `kind: export` plugin (canonical name `busbar-export-otlp`,
config alias `otlp`) that encodes Busbar's `traces` stream as protobuf `ExportTraceServiceRequest`s
and POSTs them to an OpenTelemetry collector. It is not linked into the default Busbar 1.6.0
binary; install it as a signed plugin tarball.

| kind | alias | crates | busbar | license |
|---|---|---|---|---|
| `export` | `otlp` | `busbar-export-otlp` (logic), `busbar-export-otlp-plugin` (cdylib) | 1.6.0 (SDK `1.6.0-rc.2` from the `.busbar-ref` tag; commit resolved in `Cargo.lock`) | Apache-2.0 |

## Installation (Busbar 1.6.0)

Place the signed `busbar-export-otlp` tarball in the plugin directory and enable plugin loading:

```yaml
plugins:
  enabled: true
  dir: plugins
```

First-party tarballs are verified automatically, with no extra trust configuration: the plugin
root keys (ECDSA P-256) embedded in the Busbar binary verify the keys document carried in the
tarball, which authorizes the signer of the release manifest that lists the artefact. A bare
signature, even by a trusted root, is refused. `busbar --list-plugins` inventories the tarballs
from their manifests without loading plugin code; check a configuration with `busbar --validate`. See Busbar's
[plugin documentation](https://github.com/GetBusbar/busbar/blob/main/docs/plugins.md) and
[signature verification guide](https://github.com/GetBusbar/busbar/blob/main/docs/verify.md).

## Configuration

Name the plugin from an entry in the `export:` map:

```yaml
export:
  traces:
    module: otlp
    settings:
      url: https://collector.example:4318/v1/traces
```

| Setting | Type | Required | Description |
|---|---|---|---|
| `url` | string | yes | OTLP/HTTP traces endpoint. Supply the full path; `/v1/traces` is never appended. The port is the one the URL states, otherwise the scheme default (443 or 80). May be a literal or a module reference that the host resolves before the plugin sees it. |

No other keys are accepted: an unknown field, a duplicate `url`, a non-string `url`, a missing
`url`, or settings that are not a JSON object are refused at `check` and `open` (`R_CONFIG`).

`url` validation, enforced by both `check` and `open`:

- The scheme must be `https://` or `http://`. The host's `loopback-allowed` egress class then
  permits plaintext `http://` only to a loopback collector.
- The cleaned URL (after userinfo and any fragment are removed) must not exceed 2,048 bytes in the
  plugin. At open, the Busbar host also enforces a 2,048-byte limit on the raw `settings.url` value
  (including userinfo and fragment) and requires a canonical host and port (no empty port, short or
  integer IPv4, percent-encoded host, or raw IDN host).
- A fragment (`#…`) is accepted and dropped: it is never sent.
- Userinfo (`https://user:pass@collector/…`) is never sent in the URL. Each half is
  percent-decoded and sent as an `Authorization: Basic` header (RFC 7617). Settings are refused,
  without naming the credential, when the userinfo cannot be sent as written: a `:` in the
  username (`%3A`), an ASCII control character in either half, or a half that is not UTF-8. The
  exporter never sends without the credential the operator configured.
- A URL with an `@` after its host is refused as ambiguous. Percent-encode a `/`, `?` or `#`
  inside the credential (`%2F`, `%3F`, `%23`), and write an `@` meant for the path, query or
  fragment as `%40`.

### Private, cluster and loopback collectors

The host checks the collector host and port against the declared FETCH setting, `settings.url`.
It uses the scheme default when the URL omits the port. Run `busbar --validate` to check the
configuration. There is no per-export `private_reach` setting.

At delivery, the host applies its destination guard to the resolved addresses. With the default
`outbound.block_private_addresses: true`, this exporter's `loopback-allowed` class permits loopback
but refuses other private addresses, including private cluster IPs. A cluster collector needs
HTTPS and a host policy that permits its addresses. The outbound setting applies globally.
Cloud metadata addresses and the host's own listeners remain blocked.

A loopback collector can use HTTP with explicit plaintext acceptance beside `module`.

```yaml
export:
  traces:
    module: otlp
    insecure_transport: { accept: plaintext, reason: "Collector runs on loopback" }
    settings:
      url: http://127.0.0.1:4318/v1/traces
```

See Busbar's [configuration reference](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md#advanced).

### Multiple collectors

Several named `module: otlp` exports can send traces to independent collectors. The host owns one
shared trace producer; each export instance has its own endpoint and delivery state.

## Behavior

**Wire format.** Each batch of the `traces` stream that holds at least one encodable span becomes
one `POST` with `content-type: application/x-protobuf`, carrying one resource
(`service.name = busbar`), one scope (`busbar`) and one span per record with a usable trace and
span id, in batch order. Full span records take precedence and require unsigned nanosecond
timestamps with `start_ns <= end_ns`. They keep typed attributes, named events and error status.
Entries without a nonempty string event name or with a mistyped `time_ns` count toward
`dropped_events_count`, and mistyped non-array `attributes` or `events` fields are counted as
dropped. For a projected record, the span's identity, name and timing fields (`start` and
`duration_us`, defaulting to 0 when omitted or not unsigned integers) are used and the remaining
non-null fields (including a non-object `span` field) become `busbar.<name>` attributes. The encoder
keeps the last occurrence of each raw key and drops nulls. When several fields map to the same
attribute, the last surviving value wins. For example, `pool` and `attr.pool` both map to
`busbar.pool`. The exporter accepts only the `traces` stream.

**Attribute naming.** A projected field's key, after stripping an optional `attr.` prefix, always
gets the `busbar.` prefix, so projected `pool` and `busbar.pool` become `busbar.pool` and
`busbar.busbar.pool`. In a full span's attribute and event attribute lists, bare keys are placed
under `busbar.*` and qualified (dotted) keys keep their names (a qualified key repeated in one list
is sent once, with its last value, so attribute keys stay unique); when a list carries both `pool` and
`busbar.pool`, the bare key becomes `busbar.original.706f6f6c` (UTF-8 hex of `pool`) rather than
overwriting the other attribute, and further `.original` suffixes resolve an already occupied name.
An escaped name takes at most 16 `.original` suffixes; a further copy of the same bare key in one
list is omitted. Each span and event reports omitted list entries in `dropped_attributes_count`.
Strings, booleans, signed integers and arrays keep their types. Unsigned 64-bit integers above
`i64::MAX` and numbers outside the finite double range are sent as decimal strings. Other objects
apart from non-finite markers are sent as JSON text.

**Non-finite numbers.** The host's exact one-member JSON markers `{"$busbar_f64":"NaN"}`,
`{"$busbar_f64":"inf"}` and `{"$busbar_f64":"-inf"}` become OTLP double values. Ordinary strings
and other objects keep their existing encoding.

**Delivery.** Core owns batching, retries, backoff and the drop policy. A 2xx acknowledges every
line of the batch. A non-2xx status or a failed request fails the delivery. A batch with no
encodable span is acknowledged without a POST. Blank lines are skipped silently. Invalid JSON,
unusable trace or span IDs and invalid full-span intervals each cause a record to be skipped,
with one counted warning per reason per delivery attempt. Skipped lines are acknowledged only
with the rest of the batch. If the delivery fails, core may offer the same lines again, and the
exporter re-parses them and repeats the warnings on that attempt. A batch
that does not frame, holds a non-text record, or whose line count differs from the host's count is
refused before anything is sent.

**Admission.** If the host refuses the first completed request (its egress class does not allow
the target), the exporter logs `…; disabling OTLP trace export` and refuses every later batch
without sending, until restart or reload. The first HTTP response for an active instance logs
`OTLP tracing enabled`, including when the collector returns an error status.

**Retry-After.** On HTTP 429 or 503, a single `Retry-After` header supplies a delay hint in seconds
or as an HTTP-date. The pinned date parser accepts four-digit years from 1970 through 9999 and maps
obsolete two-digit years to 1970–2069. Dates are converted to seconds with the host clock, and a
past date gives a zero-second hint. Duplicate or malformed headers, unsupported dates, and dates
received without a host timestamp give no hint. Core applies its retry policy and delay limits.

**Collector replies.** Partial rejections report the rejected count; collector warnings report
their message. A message with invalid UTF-8 displays replacement characters while keeping a valid
rejection count. If protobuf decoding fails on a 2xx reply, the batch is acknowledged with a
warning that partial-success details are unavailable. The reply body is capped at 64 KiB; when a
size limit is exceeded the host returns a failure without an HTTP status and the exporter reports a
delivery failure.

### Diagnostics

| Code | Meaning |
|---|---|
| `BUSBAR-busbar-export-otlp-7140` | Exporter disabled: the host refused the collector target |
| `BUSBAR-busbar-export-otlp-7141` | Collector answered non-2xx |
| `BUSBAR-busbar-export-otlp-7142` | Delivery failed (transport error, refusal after the first request, or size limit) |
| `BUSBAR-busbar-export-otlp-7143` | Collector partially rejected a batch |
| `BUSBAR-busbar-export-otlp-7144` | Trace record skipped (invalid JSON, identity or full-span interval) |
| `BUSBAR-busbar-export-otlp-7145` | Collector warning, or an unreadable 2xx reply |

Full entries are in [`docs/diagnostics.json`](docs/diagnostics.json).

## Security

- **Credential custody.** URL userinfo moves into the `Authorization` header and is never sent in
  the URL. The configured URL, the endpoint and the header value are wiped from memory when
  dropped, and settings parsing decodes into a wiping buffer.
- **Origin-only declaration.** At `check` the plugin declares only the collector's scheme, host and
  port to the host, so a host refusal does not print the path or query.
- **Log masking.** Lines that name the collector show it with userinfo masked (`***@`), any path
  other than `/` or `/v1/traces` shown as `/***`, any query as `?***`, and the fragment dropped.
  Skipped-record warnings carry only a count and do not name the endpoint.
- **Scrubbing.** Host failures are reported with fixed messages derived from the host's error
  kind, never host-supplied text. Collector partial-success and warning messages are scrubbed of
  the URL's secret-bearing parts (userinfo, nondefault path segments, query values, query fields
  without a value, fragment, the `Authorization` value), including their decoded forms, then quoted.
  After scrubbing, a message longer than 256 characters is cut to 256 characters followed by `…`.
- **Fail closed.** Settings whose credential cannot be sent exactly as written are refused rather
  than sent without it; ambiguous credential-bearing URLs are refused; egress is the host's
  `loopback-allowed` class, admitted by the host's destination guard.
- **Signed distribution.** The cdylib exports exactly one symbol, `busbar_plugin`, and only in the
  `dropped-in` build; Busbar verifies the tarball signature before loading it.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Build and test

```bash
cargo build --release -p busbar-export-otlp-plugin --features dropped-in
cargo test --workspace --locked
```

### Conformance

[`testing/conformance/suites.tsv`](testing/conformance/suites.tsv) lists two suites, `otlp` and
`otel-semconv-weaver`. Each builds this plugin workspace with its lock (the SDK from the
`.busbar-ref` tag, at the commit recorded in `Cargo.lock`), runs with `CONFORMANCE_OUT` set and
writes its verdict there; `otel-semconv-weaver` evaluates the spans the `otlp` suite captured from
the collector.

[`otlp`](testing/otlp-conformance/README.md) tests the plugin's request builder against the
official OpenTelemetry Collector (contrib 0.163.2, pinned by image digest). All three legs must
pass:

- **Control:** `telemetrygen` (0.163.0, pinned by digest) sends traces, metrics and logs over
  OTLP/HTTP and OTLP/gRPC, and all of it must arrive well formed.
- **Negative control:** a corrupt protobuf body (garbage and truncated) and a wrong or unusable
  content-type must get a 4xx and write nothing, and the span comparison must catch each planted
  loss (a dropped attribute, a shifted timestamp, a changed id).
- **Subject:** a driver built from this repository's `busbar-export-otlp` crate (`export-otlp/`) builds the request for
  [`testing/otlp-conformance/fixture.jsonl`](testing/otlp-conformance/fixture.jsonl) and POSTs it
  to the collector. The collector's file output is compared with what the fixture requires (ids,
  names, timestamps, typed attributes, events, status, resource and scope).

The plugin exports traces only, so metrics and logs are covered by the control alone.

[`otel-semconv-weaver`](testing/weaver-conformance/README.md) checks every captured resource,
span, event and link attribute with official OpenTelemetry Weaver v0.28.0 (`--fail-on violation`,
built-in policies) against the busbar-semconv registry, which depends on the official
OpenTelemetry semantic conventions v1.45.0. It is a sample-based evaluation, not certification.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
