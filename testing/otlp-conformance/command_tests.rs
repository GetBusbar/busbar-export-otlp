// SPDX-License-Identifier: Apache-2.0
//! Behavioral tests for command.sh, the suite's bounded-command helper; no collector, Docker
//! daemon or compiler is involved. Compiled into busbar-export-otlp's test target.

use std::io::{BufRead, BufReader};
use std::os::unix::{ffi::OsStrExt, process::CommandExt};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc;
use std::time::Duration;

/// Room for a loaded runner to start the nested fixture shell before the helper's deadline.
const COMMAND_SECONDS: &str = "3";
const TEST_WAIT_SECONDS: &str = "10";
/// The fixture's finite sleep cleans up after a regressed helper.
const FIXTURE_FAILSAFE_SECONDS: u32 = 20;
const TIMEOUT_EXIT: i32 = 124;
const UNAVAILABLE_EXIT: i32 = 127;
const USAGE_EXIT: i32 = 2;
const SIGNAL_EXIT_OFFSET: i32 = 128;
const SIGTERM: i32 = 15;
const FIXTURE_EXIT: i32 = 7;
const READY: &str = "command and child started";

fn helper() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../testing/otlp-conformance/command.sh")
}

/// A fixture whose child inherits stdout: output cannot reach EOF while the child lives.
fn group_fixture() -> String {
    format!("sleep {FIXTURE_FAILSAFE_SECONDS} & echo '{READY}'; sleep {FIXTURE_FAILSAFE_SECONDS}")
}

fn run(args: &[&str]) -> Output {
    let mut command = Command::new("bash");
    command.arg(helper()).args(args);
    bounded_output(command)
}

fn bounded_output(mut command: Command) -> Output {
    let child = command
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start helper");
    finish(child)
}

fn finish(child: Child) -> Output {
    let pid = child.id();
    let (tx, rx) = mpsc::channel();
    let waiter = std::thread::spawn(move || {
        let _ = tx.send(child.wait_with_output().expect("collect helper output"));
    });
    let result = rx.recv_timeout(Duration::from_secs(TEST_WAIT_SECONDS.parse().unwrap()));
    if result.is_err() {
        Command::new("kill")
            .args(["-KILL", "--", &format!("-{pid}")])
            .status()
            .expect("clean up timed-out test process");
    }
    let output =
        result.expect("helper must finish and close all inherited pipes within the test deadline");
    waiter.join().expect("output reader");
    output
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn a_command_that_cannot_start_exits_unavailable() {
    let o = run(&[TEST_WAIT_SECONDS, "./no-such-program"]);
    assert_eq!(o.status.code(), Some(UNAVAILABLE_EXIT));
    assert!(stderr(&o).contains("cannot start"), "{}", stderr(&o));
}

#[test]
fn the_deadline_must_be_positive_whole_seconds_and_a_command_is_required() {
    for seconds in ["0", "-1", "1.5", "inf", "x"] {
        let o = run(&[seconds, "true"]);
        assert_eq!(o.status.code(), Some(USAGE_EXIT), "{seconds}");
        assert!(
            stderr(&o).contains("timeout must be positive whole seconds"),
            "{seconds}"
        );
    }
    let o = run(&[TEST_WAIT_SECONDS]);
    assert_eq!(o.status.code(), Some(USAGE_EXIT));
    assert!(stderr(&o).contains("a command is required"));
}

#[test]
fn success_preserves_output_and_the_commands_exit_status() {
    let program = format!("echo out; echo err >&2; exit {FIXTURE_EXIT}");
    let o = run(&[TEST_WAIT_SECONDS, "sh", "-c", &program]);
    assert_eq!(o.status.code(), Some(FIXTURE_EXIT));
    assert_eq!(stdout(&o), "out\n");
    assert_eq!(stderr(&o), "err\n");
}

#[test]
fn timeout_finishes_the_owned_group_and_retains_its_output() {
    let o = run(&[COMMAND_SECONDS, "sh", "-c", &group_fixture()]);
    assert_eq!(o.status.code(), Some(TIMEOUT_EXIT));
    assert!(stdout(&o).contains(READY));
    assert!(stderr(&o).contains("timed out"), "{}", stderr(&o));
}

#[test]
fn a_completed_leader_does_not_leave_a_child_holding_the_output_pipe() {
    let program = format!("sleep {FIXTURE_FAILSAFE_SECONDS} & echo '{READY}'; exit {FIXTURE_EXIT}");
    let o = run(&[COMMAND_SECONDS, "sh", "-c", &program]);
    assert_eq!(o.status.code(), Some(FIXTURE_EXIT));
    assert!(stdout(&o).contains(READY));
}

#[test]
fn term_finishes_the_owned_group_and_reaps_the_command() {
    let mut helper = Command::new("bash")
        .arg(helper())
        .args([TEST_WAIT_SECONDS, "sh", "-c", &group_fixture()])
        .process_group(0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn command.sh");
    let pipe = helper.stdout.take().expect("stdout");
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        let mut pipe = BufReader::new(pipe);
        let mut line = String::new();
        pipe.read_line(&mut line).expect("read ready line");
        tx.send((line, pipe)).expect("report readiness");
    });
    let ready = rx.recv_timeout(Duration::from_secs(TEST_WAIT_SECONDS.parse().unwrap()));
    if ready.is_err() {
        helper.kill().expect("kill helper that never became ready");
        helper.wait().expect("reap helper");
    }
    let (line, pipe) = ready.expect("fixture must announce readiness within the test deadline");
    reader.join().expect("readiness reader");
    // Keep the original stdout pipe attached while waiting: descendants retaining it must
    // prevent completion, just as communicate() did in the original regression.
    helper.stdout = Some(pipe.into_inner());
    assert_eq!(line.trim(), READY);
    let sent = Command::new("kill")
        .args(["-TERM", &helper.id().to_string()])
        .status()
        .expect("send TERM");
    assert!(sent.success());
    let o = finish(helper);
    assert_eq!(o.status.code(), Some(SIGNAL_EXIT_OFFSET + SIGTERM));
    assert!(
        stderr(&o).contains("interrupted by signal"),
        "{}",
        stderr(&o)
    );
}

#[test]
fn verdict_strings_preserve_controls_unicode_and_non_utf8_reason_bytes() {
    let script = helper().with_file_name("json.sh");
    let mut command = Command::new("bash");
    command
        .args(["-c", "source \"$1\"; json_string \"$2\"", "json-test"])
        .arg(script)
        .arg(std::ffi::OsStr::from_bytes(
            b"quote\" slash\\\n\t\r\x08\x0c\x01 \xc3\xa9 \xf0\x9f\x98\x80 \xff\xc3(\n",
        ));
    let o = bounded_output(command);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(
        stdout(&o),
        r#""quote\" slash\\\n\t\r\b\f\u0001 \u00e9 \ud83d\ude00 \udcff\udcc3(\n""#
    );
    assert_eq!(stderr(&o), "");
}

#[test]
fn a_child_ignoring_term_is_killed_after_its_leader_exits() {
    // The child inherits ignored TERM and the output pipe from its first instruction.
    let program = format!(
        "trap '' TERM; sleep {FIXTURE_FAILSAFE_SECONDS} & echo '{READY}'; exit {FIXTURE_EXIT}"
    );
    let o = run(&[COMMAND_SECONDS, "sh", "-c", &program]);
    assert_eq!(o.status.code(), Some(FIXTURE_EXIT));
    assert!(stdout(&o).contains(READY));
}
