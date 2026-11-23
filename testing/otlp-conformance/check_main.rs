// SPDX-License-Identifier: Apache-2.0
//! Executable conformance oracle, built as an example so all dependencies stay test-only.
mod check;

fn main() -> std::process::ExitCode {
    let mut args = std::env::args().skip(1);
    let mode = args.next().unwrap_or_default();
    let (report, clean) = check::run(&mode, &args.collect::<Vec<_>>());
    print!("{report}");
    if clean {
        std::process::ExitCode::SUCCESS
    } else {
        std::process::ExitCode::FAILURE
    }
}
