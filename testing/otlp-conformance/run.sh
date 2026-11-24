#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# THE OTLP CHECK (busbar registry id `otlp`; origin ours, not third-party conformance): busbar-export-otlp exports into the official
# OpenTelemetry Collector (contrib), pinned by digest; every span it sent must arrive intact.
#
#   CONTROL           telemetrygen (the OpenTelemetry project's own generator, pinned by digest)
#                     sends traces, metrics and logs over OTLP/HTTP and OTLP/gRPC to the collector;
#                     all of it must arrive well-formed.
#   NEGATIVE CONTROL  a corrupt protobuf body and a wrong content-type must be refused by the
#                     collector (and write nothing), and the intact-comparison must catch each of a
#                     set of planted losses (dropped attribute, shifted timestamp, changed id ...).
#   SUBJECT           the plugin's own request builder (driver/main.rs, built in its locked workspace)
#                     delivers the fixture batch; the collector's file output is compared with what
#                     the fixture says must arrive: ids, names, timestamps, attributes (typed),
#                     events, status, resource and scope.
#                     NOT YET THE GATE'S SUBJECT (K-AUDIT-otlp O-3): the request builder runs from the
#                     plugin's lib test target, not the built library in BUSBAR_CONFORMANCE_SUBJECT_PLUGIN.
#                     No host path exists yet that delivers a known batch through the built library with a
#                     real FETCH (the shipped busbar only exports live tracing; busbar-release's
#                     busbar-plugin-conformance [[deliver]] answers FETCH from fakes). The verdict states what was exercised.
#
# The plugin exports traces only (its `traces` stream); metrics and logs are covered by the control.
# Verdict: pass only when all three legs hold. Contract: testing/conformance/run.sh.
#
# REPORT ($CONFORMANCE_OUT/report.json, busbar.conformance.report/1), counted from the collector's
# own file output (`otlp-check tally`): one case per fixture span, passed when it arrived exactly
# once and intact, plus one failed case per span that arrived but was never sent.
#   control           pass when every telemetrygen signal over both protocols arrived well-formed;
#                     fail otherwise; not-run when the control collector did not start.
#   negative_control  graded-red when every corrupt payload was refused, the file holds only the
#                     one good delivery, and every planted loss was caught; not-red otherwise;
#                     not-run when the subject leg did not run.
#   baseline          null: the control is held to "everything arrived well-formed".
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
OUT="${CONFORMANCE_OUT:?CONFORMANCE_OUT}"

# Harness completion only: the default is the existing collector readiness window. This does
# not change EXPORT_TIMEOUT_MS or any host/plugin delivery deadline. Slow image downloads can
# override it without changing the collector readiness, flush or graceful-stop intervals.
READINESS_TIMEOUT_SECONDS=60
READINESS_POLL_SECONDS=1
COLLECTOR_FLUSH_SECONDS=2
COLLECTOR_STOP_SECONDS=20
COMMAND_TIMEOUT_SECONDS="${OTLP_CONFORMANCE_COMMAND_TIMEOUT_SECONDS:-$READINESS_TIMEOUT_SECONDS}"

COLLECTOR_VERSION=0.163.2
COLLECTOR_IMAGE="docker.io/otel/opentelemetry-collector-contrib@sha256:7f22d2a6748110ffb6a59bc0df448bccbf501cdb667d610ede4c61d3863d5849"
TELEMETRYGEN_VERSION=0.163.0
TELEMETRYGEN_IMAGE="ghcr.io/open-telemetry/opentelemetry-collector-contrib/telemetrygen@sha256:569b79a39f8313db839a727e8eac161c66b8a6c2e633f2da4ad352ce7b383c23"
PROTO_CRATE="opentelemetry-proto $(sed -n '/name = "opentelemetry-proto"/{n;s/version = "\(.*\)"/\1/p;}' "$ROOT/Cargo.lock" | head -1)"
SPEC="Busbar own check (origin ours); receiver: OpenTelemetry Collector contrib $COLLECTOR_VERSION; OTLP/1.x ($PROTO_CRATE); telemetrygen $TELEMETRYGEN_VERSION"

say() { printf 'otlp: %s\n' "$*" >&2; }
REASONS=()
note() { REASONS+=("$*"); say "FAIL: $*"; }
# The report's control states and case counts (see REPORT above).
CONTROL_STATE=not-run
NEGATIVE_STATE=not-run
NEGATIVE_MISSES=0
neg_note() { NEGATIVE_MISSES=$((NEGATIVE_MISSES + 1)); note "$@"; }
PASSED=0
TOTAL=0

source "$HERE/json.sh"

report() {
  local name version commit
  name="$(json_string "busbar otlp round-trip check (receiver: opentelemetry-collector-contrib $COLLECTOR_VERSION)")" || return 1
  version="$(json_string "$COLLECTOR_VERSION")" || return 1
  commit="$(json_string "${COLLECTOR_IMAGE##*@}")" || return 1
  {
    printf '{\n  "schema": "busbar.conformance.report/1",\n' || return 1
    # Our own check (kind ours, origin ours); the collector is only its receiver, never the suite.
    printf '  "kind": "ours",\n  "origin": "ours",\n' || return 1
    printf '  "suite": {"name": %s, "version": %s, "commit": %s},\n' \
      "$name" "$version" "$commit" || return 1
    printf '  "passed": %d,\n  "total": %d,\n  "failed": %d,\n  "skipped": 0,\n' \
      "$PASSED" "$TOTAL" "$((TOTAL - PASSED))" || return 1
    printf '  "controls": {"control": "%s", "negative_control": "%s", "baseline": null}\n}\n' \
      "$CONTROL_STATE" "$NEGATIVE_STATE"
  } > "$OUT/report.json"
}

verdict() { # status armed reason
  local armed=false
  [ "$2" = true ] && armed=true
  {
    printf '{\n  "suite": "otlp",\n  "status": %s,\n  "armed": %s,\n' "$(json_string "$1")" "$armed"
    printf '  "standard": "OpenTelemetry Protocol (OTLP) 1.x",\n'
    printf '  "plan": %s,\n' "$(json_string "Busbar own check using the OpenTelemetry Collector as receiver: busbar-export-otlp exports into opentelemetry-collector-contrib and every span it sent must arrive intact (pass and total come from our check.rs); exercised: the plugin's request builder from its lib test target (driver/main.rs), not the gate's built subject (${BUSBAR_CONFORMANCE_SUBJECT_TEXT:-none staged})")"
    printf '  "spec_version": %s,\n  "reason": %s\n}\n' "$(json_string "$SPEC")" "$(json_string "$3")"
  } > "$OUT/verdict.json"
}

# Docker names are global to the daemon: the PID alone can repeat across hosts or PID namespaces
# sharing one daemon, and cleanup removes by name, so each run's names carry a random part too.
RUN="otlpconf-$$-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')"
[ "$RUN" != "otlpconf-$$-" ] || { verdict fail true "no random run id for the docker names"; exit 1; }
NET="$RUN"
CONTAINERS=()
COLLECTOR_PIDS=()
# The release gate passes the staged tools directory. The protected controller
# uses the fixed mount instead. Native tools communicate over loopback.
NATIVE_TOOLS=/opt/busbar-conformance/otlp
NATIVE=0
if [ -n "${BUSBAR_CONFORMANCE_ACTIVE_TOOLS:-}" ]; then
  NATIVE_TOOLS="$BUSBAR_CONFORMANCE_ACTIVE_TOOLS/otlp"
  NATIVE=1
elif [ -n "${CONFORMANCE_CAPABILITIES+x}" ]; then
  NATIVE=1
fi
NETWORK_REGISTERED=0
RUNNING_TOOL=
DEFER_INTERRUPT=0
PENDING_SIGNAL=''
PENDING_EXIT=0
# Cleanup can take ownership of the child as soon as its PID is registered.
resume_interrupts() {
  DEFER_INTERRUPT=0
  if [ -n "$PENDING_SIGNAL" ]; then
    local signal="$PENDING_SIGNAL" status="$PENDING_EXIT"
    PENDING_SIGNAL=''
    PENDING_EXIT=0
    interrupted "$signal" "$status"
  fi
}
run_tool() {
  DEFER_INTERRUPT=1
  bash "$HERE/command.sh" "$COMMAND_TIMEOUT_SECONDS" "$@" &
  RUNNING_TOOL=$!
  resume_interrupts
  local status=0
  wait "$RUNNING_TOOL" || status=$?
  RUNNING_TOOL=
  return "$status"
}
cleanup() {
  local status=$? c failed=0 log names
  trap - EXIT
  trap '' INT TERM
  PENDING_SIGNAL=''
  PENDING_EXIT=0
  if [ -n "$RUNNING_TOOL" ]; then
    kill -TERM "$RUNNING_TOOL" 2>/dev/null || :
    wait "$RUNNING_TOOL" 2>/dev/null || :
    RUNNING_TOOL=
  fi
  for c in "${COLLECTOR_PIDS[@]:-}"; do
    if [ -n "$c" ]; then
      kill -TERM "$c" 2>/dev/null || :
      kill -KILL "$c" 2>/dev/null || :
      wait "$c" 2>/dev/null || :
    fi
  done
  for c in "${CONTAINERS[@]:-}"; do
    if [ -n "$c" ]; then
      log="$OUT/work/cleanup-$c.log"
      names="$OUT/work/cleanup-$c.names"
      if ! run_tool docker rm -f "$c" > "$log" 2>&1; then
        # telemetrygen's --rm may already have removed it. Only an affirmative successful
        # listing can establish absence; a daemon/timeout error is still a cleanup failure.
        if ! run_tool docker ps -a --filter "name=^/$c\$" --format '{{.Names}}' > "$names" 2>> "$log" \
          || [ -s "$names" ]; then
          cat "$log" >&2
          say "cleanup: could not remove container $c"
          failed=1
        fi
      fi
    fi
  done
  if [ "$NETWORK_REGISTERED" = 1 ]; then
    log="$OUT/work/cleanup-network.log"
    names="$OUT/work/cleanup-network.names"
    if ! run_tool docker network rm "$NET" > "$log" 2>&1; then
      if ! run_tool docker network ls --filter "name=^$NET\$" --format '{{.Name}}' > "$names" 2>> "$log" \
        || [ -s "$names" ]; then
        cat "$log" >&2
        say "cleanup: could not remove network $NET"
        failed=1
      fi
    fi
  fi
  if [ "$failed" = 1 ] && [ "$status" = 0 ]; then
    verdict fail true "the OTLP harness could not finish resource cleanup; see cleanup logs"
    status=1
  fi
  exit "$status"
}
trap cleanup EXIT
interrupted() {
  if [ "$DEFER_INTERRUPT" = 1 ]; then
    if [ -z "$PENDING_SIGNAL" ]; then
      PENDING_SIGNAL="$1"
      PENDING_EXIT="$2"
    fi
    return
  fi
  PENDING_SIGNAL=''
  PENDING_EXIT=0
  verdict fail true "the OTLP suite was interrupted by $1"
  exit "$2"
}
trap 'interrupted INT 130' INT
trap 'interrupted TERM 143' TERM

mkdir -p "$OUT/work" || exit 1
if [ "$NATIVE" = 1 ]; then
  for tool in otelcol-contrib telemetrygen; do
    [ -f "$NATIVE_TOOLS/$tool" ] && [ ! -L "$NATIVE_TOOLS/$tool" ] && [ -x "$NATIVE_TOOLS/$tool" ] \
      || { verdict fail true "the controller did not stage the pinned $tool executable"; exit 1; }
  done
else
  command -v docker >/dev/null || { verdict fail true "docker is absent; the collector cannot run"; exit 1; }
  NETWORK_REGISTERED=1
  run_tool docker network create "$NET" >/dev/null || { verdict fail true "docker network create failed"; exit 1; }
fi

# collector_config <collector.yaml> <dir>: the collector config for a native run: loopback only, and each
# signal's file under <dir>. A JSON string is a valid YAML scalar, including for paths with whitespace.
collector_config() {
  local signal
  for signal in traces metrics logs; do
    export "OTLP_PATH_$signal=$(json_string "$2/$signal.json")"
  done
  awk '
    function replace_all(line, from, to,    out, at) {
      out = ""
      while ((at = index(line, from)) > 0) {
        out = out substr(line, 1, at - 1) to
        line = substr(line, at + length(from))
      }
      return out line
    }
    {
      line = replace_all($0, "0.0.0.0:", "127.0.0.1:")
      line = replace_all(line, "/traces.json", ENVIRON["OTLP_PATH_traces"])
      line = replace_all(line, "/metrics.json", ENVIRON["OTLP_PATH_metrics"])
      line = replace_all(line, "/logs.json", ENVIRON["OTLP_PATH_logs"])
      print line
    }' "$1"
}

# collector_start <name>: a fresh collector; sets PORT (host-published OTLP/HTTP).
collector_start() {
  local name="$RUN-$1"
  if [ "$NATIVE" = 1 ]; then
    local dir="$OUT/work/$1"
    mkdir -p "$dir" || return 1
    collector_config "$HERE/collector.yaml" "$(cd "$dir" && pwd -P)" > "$dir/collector.yaml" || return 1
    PORT=4318
    if curl -s --noproxy '*' --connect-timeout 1 --max-time 1 -o /dev/null "http://127.0.0.1:$PORT/v1/traces"; then
      echo "error: port $PORT is already in use before starting native collector" >&2
      return 1
    fi
    DEFER_INTERRUPT=1
    "$NATIVE_TOOLS/otelcol-contrib" --config "$dir/collector.yaml" > "$dir/collector.log" 2>&1 &
    COLLECTOR_PID=$!
    COLLECTOR_PIDS+=("$COLLECTOR_PID")
    resume_interrupts
    local deadline=$((SECONDS + READINESS_TIMEOUT_SECONDS))
    while [ "$SECONDS" -lt "$deadline" ]; do
      if ! kill -0 "$COLLECTOR_PID" 2>/dev/null; then
        wait "$COLLECTOR_PID" 2>/dev/null || :
        COLLECTOR_PIDS=()
        cat "$dir/collector.log" >&2
        return 1
      fi
      if curl -s --noproxy '*' --connect-timeout 1 --max-time 1 -o /dev/null -X POST -H 'content-type: application/json' -d '{}' "http://127.0.0.1:$PORT/v1/traces" && kill -0 "$COLLECTOR_PID" 2>/dev/null; then return 0; fi
      sleep "$READINESS_POLL_SECONDS"
    done
    kill -KILL "$COLLECTOR_PID" 2>/dev/null || :
    wait "$COLLECTOR_PID" 2>/dev/null || :
    COLLECTOR_PIDS=()
    return 1
  fi
  CONTAINERS+=("$name")
  run_tool docker create --name "$name" --network "$NET" --network-alias collector --user 0:0 \
    -p 127.0.0.1::4318 "$COLLECTOR_IMAGE" --config /conf.yaml >/dev/null || return 1
  run_tool docker cp "$HERE/collector.yaml" "$name:/conf.yaml" || return 1
  run_tool docker start "$name" >/dev/null || return 1
  run_tool docker port "$name" 4318/tcp > "$OUT/work/$1.port" || return 1
  PORT="$(head -1 "$OUT/work/$1.port" | sed 's/.*://')"
  [ -n "$PORT" ] || return 1
  local deadline=$((SECONDS + READINESS_TIMEOUT_SECONDS))
  while [ "$SECONDS" -lt "$deadline" ]; do
    if curl -s --noproxy '*' --connect-timeout "$READINESS_POLL_SECONDS" --max-time "$READINESS_POLL_SECONDS" \
      -o /dev/null -X POST -H 'content-type: application/json' -d '{}' "http://127.0.0.1:$PORT/v1/traces"; then return 0; fi
    sleep "$READINESS_POLL_SECONDS"
  done
  run_tool docker logs "$name" > "$OUT/work/$1.start.log" 2>&1 || :
  tail -20 "$OUT/work/$1.start.log" >&2
  return 1
}

# collector_finish <name> <dir> <signals...>: stop gracefully, copy the required signal files out.
collector_finish() {
  local name="$RUN-$1" dir="$2" failed=0 f
  shift 2
  mkdir -p "$dir" || return 1
  sleep "$COLLECTOR_FLUSH_SECONDS"
  if [ "$NATIVE" = 1 ]; then
    kill -TERM "$COLLECTOR_PID" 2>/dev/null || failed=1
    local deadline=$((SECONDS + COLLECTOR_STOP_SECONDS))
    while kill -0 "$COLLECTOR_PID" 2>/dev/null; do
      if [ "$SECONDS" -ge "$deadline" ]; then
        kill -KILL "$COLLECTOR_PID" 2>/dev/null || :
        failed=1
        break
      fi
      sleep 0.1
    done
    wait "$COLLECTOR_PID" || failed=1
    # Never leave a reaped PID available for cleanup to signal after PID reuse.
    COLLECTOR_PIDS=()
    for f in "$@"; do [ -f "$dir/$f.json" ] || failed=1; done
    return "$failed"
  fi
  if ! run_tool docker stop -t "$COLLECTOR_STOP_SECONDS" "$name" > "$dir/stop.log" 2>&1; then
    cat "$dir/stop.log" >&2
    failed=1
  fi
  for f in "$@"; do
    if ! run_tool docker cp "$name:/$f.json" "$dir/$f.json" > "$dir/copy-$f.log" 2>&1; then
      cat "$dir/copy-$f.log" >&2
      : > "$dir/$f.json"
      failed=1
    fi
  done
  if ! run_tool docker logs "$name" > "$dir/collector.log" 2>&1; then
    cat "$dir/collector.log" >&2
    failed=1
  fi
  return "$failed"
}

# check <mode> <args...>: a normal executable sharing the independently derived oracle
# with the library regression tests. Its verdict lines are in `$p`.
p=
check() {
  if [ "$BUILT" != 1 ]; then p="the checker did not build"; return 1; fi
  p="$("$CHECKER" "$@")"
  local status=$?
  if [ -z "$p" ]; then p="the checker produced no verdict"; status=1; fi
  return "$status"
}

# ---- SUBJECT build ------------------------------------------------------------------------------
say "subject: building the driver with the plugin workspace's lock and pinned contract"
# The example uses dev-dependencies; the driver stays in the private library test target.
# An explicit target directory gives the checker a known bootstrap path, including when
# Cargo paths contain quotes or spaces. The checker then decodes the driver artifact JSON.
BUILD_TARGET="${CARGO_TARGET_DIR:-$ROOT/target}"
mkdir -p "$BUILD_TARGET" || { verdict fail true "cannot create the Cargo target directory"; exit 1; }
BUILD_TARGET="$(cd "$BUILD_TARGET" && pwd -P)"
CHECKER="$BUILD_TARGET/release/examples/otlp-check"
BUILT=0
if cargo build --locked --release --manifest-path "$ROOT/Cargo.toml" -p busbar-export-otlp \
  --target-dir "$BUILD_TARGET" --example otlp-check >"$OUT/work/check-build.log" 2>&1 \
  && cargo test --locked --release --manifest-path "$ROOT/Cargo.toml" -p busbar-export-otlp \
  --target-dir "$BUILD_TARGET" \
  --lib --no-run --message-format=json >"$OUT/work/build.jsonl" 2>"$OUT/work/build.log"; then
  BUILT=1
else
  tail -30 "$OUT/work/check-build.log" "$OUT/work/build.log" >&2
  note "subject: the checker or driver does not build with the plugin's pinned dependencies"
fi
# The executable of the plugin's lib test target, from cargo's JSON messages.
DRIVER=
if [ "$BUILT" = 1 ]; then
  if ! DRIVER="$("$CHECKER" artifact "$OUT/work/build.jsonl" busbar_export_otlp)" || [ ! -x "$DRIVER" ]; then
    BUILT=0
    note "subject: cargo reported no test executable for the driver: $DRIVER"
  fi
fi


# ---- CONTROL: telemetrygen -> collector, over HTTP and gRPC, all three signals -------------------
say "control: telemetrygen $TELEMETRYGEN_VERSION -> collector $COLLECTOR_VERSION"
# With the policy checkout, use the pull-through repositories and keep the successful ref.
# A standalone run pulls the digest-pinned upstream ref directly.
pinned() {
  if [ -z "${P:-}" ]; then
    run_tool docker pull "${!1}" >&2
    return $?
  fi
  local f="$OUT/work/pulled-$1"
  run_tool bash -c '. "$1/conformance/instruments/registry.sh" && pull_pinned "$2" >&2 && printf %s "$img" > "$3"' pinned \
    "$P" "${!1}" "$f" || return 1
  printf -v "$1" %s "$(cat "$f")"
}
if [ "$NATIVE" = 0 ] && { ! pinned COLLECTOR_IMAGE || ! pinned TELEMETRYGEN_IMAGE; }; then
  verdict fail true "the pinned collector or telemetrygen image could not be pulled"; exit 1
fi
if collector_start control; then
  control_from=${#REASONS[@]}
  for proto in http grpc; do
    flag=(--otlp-insecure)
    if [ "$proto" = grpc ]; then ep=collector:4317; else ep=collector:4318; flag+=(--otlp-http); fi
    if [ "$NATIVE" = 1 ]; then ep="${ep/collector/127.0.0.1}"; fi
    for sig in traces metrics logs; do
      count=(--"$sig" 5)
      generator="$RUN-telemetrygen-$proto-$sig"
      if [ "$NATIVE" = 1 ]; then
        generator_command=("$NATIVE_TOOLS/telemetrygen")
      else
        CONTAINERS+=("$generator")
        generator_command=(docker run --rm --name "$generator" --network "$NET" "$TELEMETRYGEN_IMAGE")
      fi
      run_tool "${generator_command[@]}" "$sig" --otlp-endpoint "$ep" "${flag[@]}" \
        --service "ctl-$proto" "${count[@]}" --rate 0 >"$OUT/work/telemetrygen-$proto-$sig.log" 2>&1 \
        || note "control: telemetrygen $sig over $proto failed ($(tail -1 "$OUT/work/telemetrygen-$proto-$sig.log"))"
    done
  done
  collector_finish control "$OUT/work/control" traces metrics logs || note "control: collector stop or output capture failed"
  for proto in http grpc; do
    for sig in traces metrics logs; do
      check control "$OUT/work/control" "ctl-$proto" "$sig" 5 || note "control ($proto $sig): $p"
    done
  done
  if [ "${#REASONS[@]}" -eq "$control_from" ]; then CONTROL_STATE=pass; else CONTROL_STATE=fail; fi
else
  note "control: the collector did not start"
fi

# ---- SUBJECT + NEGATIVE CONTROL ------------------------------------------------------------------
if [ "$BUILT" = 1 ]; then
  if collector_start subject; then
    URL="http://127.0.0.1:$PORT/v1/traces"
    say "subject: delivering the fixture batch to $URL"
    if ! run_tool env BUSBAR_OTLP_DRIVER_MODE=send BUSBAR_OTLP_DRIVER_ARG1="$URL" BUSBAR_OTLP_DRIVER_ARG2="$HERE/fixture.jsonl" "$DRIVER" --ignored --exact conformance_driver::driver --nocapture >"$OUT/work/send.log" 2>&1; then
      send_reason="$(grep -m1 '[^[:space:]]' "$OUT/work/send.log" || true)"
      note "subject: plugin export failed (${send_reason:-see send.log})"
    fi
    # The body runs under the same deadline as every other tool; the negative controls built from
    # it run only when it was built, so a missing body is one reason, not three false ones.
    BODY=0
    if run_tool env BUSBAR_OTLP_DRIVER_MODE=body BUSBAR_OTLP_DRIVER_ARG1="$HERE/fixture.jsonl" BUSBAR_OTLP_DRIVER_ARG2="$OUT/work/body.bin" "$DRIVER" --ignored --exact conformance_driver::driver --nocapture && [ -s "$OUT/work/body.bin" ]; then
      BODY=1
    else
      neg_note "subject: no body built"
    fi

    # negative controls on the wire: each MUST be refused with a 4xx.
    head -c 64 /dev/zero | tr '\0' '\377' > "$OUT/work/garbage.bin"
    neg() { # label content-type file
      local code
      if ! run_tool curl -sS --noproxy '*' --connect-timeout "$COMMAND_TIMEOUT_SECONDS" --max-time "$COMMAND_TIMEOUT_SECONDS" \
        -o /dev/null -w '%{http_code}' -X POST -H "content-type: $2" --data-binary "@$3" "$URL" > "$OUT/work/negative-status"; then
        neg_note "negative control: $1 request failed"
        return
      fi
      code="$(cat "$OUT/work/negative-status")"
      case "$code" in 4??) say "negative control: $1 -> $code (refused)";; *) neg_note "negative control: $1 was answered $code, not refused";; esac
    }
    neg "corrupt protobuf (garbage)" application/x-protobuf "$OUT/work/garbage.bin"
    if [ "$BODY" = 1 ]; then
      head -c 40 "$OUT/work/body.bin" > "$OUT/work/truncated.bin"
      neg "corrupt protobuf (truncated)" application/x-protobuf "$OUT/work/truncated.bin"
      neg "wrong content-type" text/plain "$OUT/work/body.bin"
      neg "no usable content-type" application/octet-stream "$OUT/work/body.bin"
    fi

    collector_finish subject "$OUT/work/subject" traces || note "subject: collector stop or output capture failed"
    check compare "$HERE/fixture.jsonl" "$OUT/work/subject/traces.json" || note "subject: $p"
    echo "$p" >&2
    # the report counts, from the same collector output the comparison read
    if check tally "$HERE/fixture.jsonl" "$OUT/work/subject/traces.json" && read -r PASSED TOTAL <<<"$p" \
      && [[ "$PASSED" =~ ^[0-9]+$ && "$TOTAL" =~ ^[0-9]+$ ]] && [ "$PASSED" -le "$TOTAL" ]; then
      :
    else
      PASSED=0 TOTAL=0
      note "subject: the spans could not be tallied: $p"
    fi
    # the refused payloads wrote nothing: the file holds exactly the one delivery's spans
    n=; want=
    if check count "$OUT/work/subject/traces.json" && n="$p" && check want "$HERE/fixture.jsonl" && want="$p"; then
      [ "$n" = "$want" ] || neg_note "negative control: the collector holds $n spans, the one good delivery had $want"
    else
      neg_note "negative control: the spans could not be counted: $p"
    fi
    check bites "$HERE/fixture.jsonl" "$OUT/work/subject/traces.json" || neg_note "negative control: $p"
    echo "$p" >&2
    if [ "$NEGATIVE_MISSES" -eq 0 ]; then NEGATIVE_STATE=graded-red; else NEGATIVE_STATE=not-red; fi
  else
    note "subject: the collector did not start"
  fi
fi

report || note "could not write required report.json"
if [ "${#REASONS[@]}" -eq 0 ]; then
  verdict pass true "control (telemetrygen http+grpc, traces+metrics+logs) round-tripped; corrupt protobuf and wrong content-type refused; planted losses caught; every plugin span arrived intact"
  exit $?
fi
reason="$(printf '%s; ' "${REASONS[@]}")"
verdict fail true "${reason%; }"
exit 1
