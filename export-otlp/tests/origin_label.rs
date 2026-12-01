//! Owner scope (30 Nov): the otlp check is Busbar's own. The collector is only the receiver, so the verdict must
//! not present opentelemetry-collector-contrib as the suite, and must say the pass/total come from our check.

use std::fs;
use std::path::PathBuf;

#[test]
fn the_verdict_names_our_check_with_the_collector_as_receiver() {
    let run = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../testing/otlp-conformance/run.sh"),
    )
    .expect("run.sh");
    assert!(
        run.contains("Busbar's own check using the OpenTelemetry Collector as receiver"),
        "the plan says whose check this is"
    );
    assert!(
        run.contains(
            "SPEC=\"Busbar own check (origin ours); receiver: OpenTelemetry Collector contrib"
        ),
        "spec_version names the collector as the receiver, not as the suite"
    );
    assert!(!run.contains("exporting into the official opentelemetry-collector-contrib;"));
}
