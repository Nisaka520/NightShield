//! In-memory exercises on generated data only.
#![forbid(unsafe_code)]

// Unify backend features so dependencies clear their working state on drop.
use {blake2 as _, hmac as _, poly1305 as _};

mod analysis;
mod cascade;
mod ciphers;
mod error;
mod eval;
mod keyed;
mod private_params;
mod traits;

#[cfg(test)]
#[path = "../reader/decode.rs"]
mod independent_reader;
#[cfg(test)]
mod tests;

use error::{LabError, LabResult};

use std::process::ExitCode;

fn run(args: &[String]) -> LabResult<()> {
    match args {
        [] => help(),
        [arg] if arg == "--help" || arg == "-h" => help(),
        [arg] if arg == "--profile" => {
            private_params::print_profile();
            Ok(())
        }
        [arg] if arg == "bench" => eval::bench(),
        [arg] if arg == "analyze" => eval::analyze(None),
        [arg] if arg == "study-all" => analysis::study_all(),
        [arg] if arg == "cascade-test" => eval::cascade_test(),
        [arg, option] if arg == "cascade-test" && option == "--emit-demo" => eval::emit_demo(),
        [op, flag, name] if flag == "--cipher" => match op.as_str() {
            "analyze" => eval::analyze(Some(ciphers::named(name).ok_or(LabError::Usage)?)),
            "eval" => eval::report(ciphers::named(name).ok_or(LabError::Usage)?),
            "rounds" => eval::rounds(ciphers::named(name).ok_or(LabError::Usage)?),
            "study" => analysis::study(keyed::named(name).ok_or(LabError::Usage)?, None),
            "degrade" => analysis::degrade(keyed::named(name).ok_or(LabError::Usage)?),
            "timing" => analysis::timing_check(keyed::named(name).ok_or(LabError::Usage)?),
            _ => Err(LabError::Usage),
        },
        [op, flag, name, rflag, rval]
            if op == "study" && flag == "--cipher" && rflag == "--rounds" =>
        {
            let cipher = keyed::named(name).ok_or(LabError::Usage)?;
            let rounds: usize = rval.parse().map_err(|_| LabError::Usage)?;
            analysis::study(cipher, Some(rounds))
        }
        _ => Err(LabError::Usage),
    }
}

fn help() -> LabResult<()> {
    println!(
        "cipher-lab | synthetic in-memory checks only
  --profile                                         format ID and SHA-256 fingerprint
  analyze [--cipher <name>]                         public block KAT + stream checks
  eval --cipher <arx|feistel|spn|my_custom>         stream correctness and rejection
  rounds --cipher <arx|feistel|spn|my_custom>       repeat complete public codecs
  study --cipher <name> [--rounds <N>]              SAC/BIC + NIST SP 800-22 subset
  study-all                                         compare all keyed teaching ciphers
  degrade --cipher <name>                           reduced-round diffusion curve
  timing --cipher <name>                            dudect-style Welch t-test benchmark
  cascade-test                                      USBLAB02 authentication
  cascade-test --emit-demo                          binary sample for lab-read
  bench                                             stream timing"
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os()
        .skip(1)
        .map(|s| s.to_string_lossy().into_owned())
        .collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cipher-lab | {e}");
            if e == LabError::Usage {
                ExitCode::from(2)
            } else {
                ExitCode::FAILURE
            }
        }
    }
}
