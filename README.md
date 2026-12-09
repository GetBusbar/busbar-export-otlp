<!-- fleet:header:begin (rendered by `busbar-release plugin heal` from example-private/busbar-release template/ and busbar's plugins.yaml; edit it there) -->
# busbar-export-otlp

First-party signed kind:export plugin cdylib: the OTLP trace export sink (module: otlp), packaged as a droppable busbar plugin. Drop the signed tarball into plugins/ and name it from an export.<name>.module: otlp block.

| kind | alias | crate | busbar | license |
|---|---|---|---|---|
| `export` | `otlp` | `busbar-export-otlp-plugin` | 1.6.0 (pinned in `.busbar-ref`) | Apache-2.0 |

<!-- fleet:header:end -->

## What it is for

`busbar-export-otlp` sends the `traces` stream to an OTLP/HTTP protobuf collector. Each batch
becomes one request with resource `service.name = busbar` and scope `busbar`. Full span records
preserve typed attributes, events, nanosecond timestamps and error status.

The host's exact one-member JSON markers `{"$busbar_f64":"NaN"}`,
`{"$busbar_f64":"inf"}` and `{"$busbar_f64":"-inf"}` become OTLP double values,
preserving non-finite attributes. Ordinary strings and other objects keep their existing encoding.

Core owns retries, backoff and the drop policy. A transport failure or non-2xx response fails
the delivery. A connector refusal on the first completed FETCH disables the exporter until
restart or reload. The first HTTP response for an active instance logs `OTLP tracing enabled`,
including when the collector returns an error status.

An HTTP 429 or 503 can supply a single `Retry-After` header as a delay in seconds or an HTTP-date.
The pinned date parser accepts four-digit years from 1970 through 9999 and maps obsolete two-digit
years to 1970–2069. The exporter converts parsed dates to seconds using the host clock. A parsed
past date supplies a zero-second hint. Duplicate or malformed headers, unsupported dates, and dates
received without a host timestamp supply no hint. Core applies its retry policy and delay limits.

Collector partial rejections report the rejected count, and collector warnings report their
message. A message with invalid UTF-8 displays replacement characters while preserving a valid
rejection count. If protobuf decoding fails on a 2xx reply, the exporter acknowledges the batch
and warns that partial-success details are unavailable. FETCH caps the reply body at 64 KiB.
When a size limit is exceeded, the host returns a FETCH failure without an HTTP status, and the
exporter reports a delivery failure.

Diagnostics are `BUSBAR-busbar-export-otlp-7140` (disabled),
`BUSBAR-busbar-export-otlp-7141` (non-2xx), `BUSBAR-busbar-export-otlp-7142` (delivery failure),
`BUSBAR-busbar-export-otlp-7143` (partial rejection), `BUSBAR-busbar-export-otlp-7144` (skipped record),
and `BUSBAR-busbar-export-otlp-7145` (collector warning). Foreign error text is scrubbed and quoted.
Scrubbing covers standalone nondefault path segments and query values, including decoded forms.
Collector messages are capped after scrubbing.

## Config

Configured from an `export.<name>.module: otlp` block. Its `settings:` are:

- `url` (required): the OTLP/HTTP traces endpoint, e.g. `https://collector.example:4318/v1/traces`. It must be `https://`; plaintext `http://` is allowed only to a loopback collector. Userinfo in the url (`https://user:pass@collector/…`) is not sent in the url: it becomes an `Authorization: Basic` header, and every log line masks it. A url whose credential holds an unescaped `/`, `?` or `#` is refused as ambiguous; percent-encode it (`%2F`, `%3F`, `%23`).
  Write any `@` in the path, query or fragment as `%40` to avoid an ambiguous URL.

Private destinations are governed by busbar's one destination guard, not by this plugin: the plugin never dials on its own. A collector on a private, loopback or cluster address (an in-cluster collector, say) is refused with BUSBAR-5051 until the export instance's `private_reach` lists its exact origin. `private_reach` sits beside `module`, is core's (never part of the plugin's settings), and takes `https://host[:port]`, or `http://host[:port]` on loopback only:

```yaml
export:
  traces:
    module: otlp
    private_reach: ["https://otel-collector.observability.svc.cluster.local:4318"]
    settings:
      url: https://otel-collector.observability.svc.cluster.local:4318/v1/traces
```

A collector on loopback needs it too (`private_reach: ["http://localhost:4318"]`, with the instance's `insecure_transport: { accept: plaintext, reason: "..." }` for plaintext). `advanced.allow_destinations` is removed: busbar ignores it and grants nothing through it. The scheme rule is the same guard's: `https://`, or plaintext `http://` to loopback only. A cloud-metadata address is refused whatever is listed. See busbar's [configuration reference](https://github.com/GetBusbar/busbar/blob/main/docs/configuration.md#advanced).

Multiple named `module: otlp` exports can send traces to independent collectors. The host owns
one shared trace producer; each export instance has its own endpoint and delivery state.

## Differences from 1.5.5

- Multiple OTLP collector instances are supported. The old single-instance restriction belonged
  to the previous tracer setup and no longer applies to independent export sinks.

- A url whose username holds a `:` (written `%3A`, e.g. `https://us%3Aer:pass@collector/…`)
  cannot be an `Authorization: Basic` credential under RFC 7617. Busbar 1.5.5 sent
  `Basic base64(us:er:pass)`, which a collector reads as user `us`. RFC 7617 also forbids ASCII
  control characters in either field, and its `charset=UTF-8` needs both fields to decode to
  UTF-8. In each case `check` and `open` refuse the settings (`R_CONFIG`) without naming the
  credential, so the exporter never sends without the credential the operator configured.

## Build

```bash
cargo build --release -p busbar-export-otlp-plugin --features dropped-in
```

## Tests

```bash
cargo test --workspace --locked
```

### Conformance

`testing/conformance/suites.tsv` lists the conformance suites (here `otlp` and `otel-semconv-weaver`); the plugin CI test job (busbar-release `ci/conformance.yml`) runs each row against busbar at the commit in `.busbar-ref` with `CONFORMANCE_SUITE` and `CONFORMANCE_OUT` set, and each suite writes its verdict under `CONFORMANCE_OUT`.

`testing/otlp-conformance/run.sh` is the `otlp` suite: the plugin's request builder against the official OpenTelemetry Collector (contrib 0.163.2, pinned by image digest). Three legs, all of which must hold:

- control: `telemetrygen` (0.163.0, pinned by digest) sends traces, metrics and logs over OTLP/HTTP and OTLP/gRPC to the collector, and all of it must arrive well formed.
- negative control: a corrupt protobuf body (garbage and truncated) and a wrong or unusable content-type must be answered with a 4xx and write nothing, and the span comparison must catch each of a set of planted losses (a dropped attribute, a shifted timestamp, a changed id).
- subject: a driver built from this repo's `export-otlp` crate against busbar at the pin builds the request for `testing/otlp-conformance/fixture.jsonl` and POSTs it to the collector; the collector's file output is compared with what the fixture says must arrive (ids, names, timestamps, typed attributes, events, status, resource and scope).

The plugin exports traces only, so metrics and logs are covered by the control alone.

## License

Apache-2.0. See [LICENSE](LICENSE).
