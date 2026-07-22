//! Command line front end for the EIP-55 checksummer.

mod eip55;
mod keccak;

use std::process::ExitCode;

const USAGE: &str = "\
usage: eip55 <command> [address]

commands:
  checksum <address>  print the EIP-55 mixed-case form
  verify <address>    exit 0 when the input casing already matches
  help                print this message
";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(code) => ExitCode::from(code),
    }
}

fn run(args: &[String]) -> Result<(), u8> {
    let mut parts = args.iter();
    let command = match parts.next() {
        Some(value) => value.as_str(),
        None => {
            eprint!("{}", USAGE);
            return Err(2);
        }
    };
    let address = parts.next();
    if parts.next().is_some() {
        eprintln!("error: unexpected extra argument");
        return Err(2);
    }

    match command {
        "checksum" => match address {
            Some(value) => match eip55::checksum(value) {
                Ok(rendered) => {
                    println!("{}", rendered);
                    Ok(())
                }
                Err(err) => {
                    eprintln!("error: {}", err);
                    Err(1)
                }
            },
            None => {
                eprintln!("error: checksum needs an address");
                Err(2)
            }
        },
        "verify" => match address {
            Some(value) => match eip55::verify(value) {
                Ok(true) => Ok(()),
                Ok(false) => {
                    eprintln!("mismatch: {}", value);
                    Err(1)
                }
                Err(err) => {
                    eprintln!("error: {}", err);
                    Err(1)
                }
            },
            None => {
                eprintln!("error: verify needs an address");
                Err(2)
            }
        },
        "help" | "--help" | "-h" => {
            print!("{}", USAGE);
            Ok(())
        }
        other => {
            eprintln!("error: unknown command {:?}", other);
            Err(2)
        }
    }
}
