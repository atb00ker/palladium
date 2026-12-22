//! Palladium without a window. Requests and results are JSON on standard input and output.

use std::io::{self, BufRead, Read, Write};
use std::process::ExitCode;

use palladium_domain::Refusal;
use palladium_domain::rule::Rule;
use palladium_native::change::Change;
use palladium_native::commit::Request;
use palladium_native::{Error, System};
use palladium_tools::proposals::Proposals;
use palladium_tools::rpc::Server;
use serde::Serialize;
use serde::de::DeserializeOwned;

const USAGE: &str = "\
Usage: palladiumctl COMMAND

  list             Every profile, and whether this machine can apply changes
  show FILENAME    One profile with its rules, revision and source text
  features         What the running kernel can enforce
  review < RULES   The policy text and plain-language effect of a list of rules
  check < REQUEST  Compile a change with the installed parser, without applying it
  apply < REQUEST  Ask for authorization and apply a change
  apps             Applications without limits, and what each profile is for
  sets             The rule sets that apps can share
  activity         What AppArmor blocked in the last day, and which apps need a restart
  setup            What has to be in place before rules have an effect
  change < CHANGE  Ask for authorization, then add, remove or switch apps and rule sets
  mcp              Serve an AI client on standard input and output (docs/mcp.md)

A request is {\"filename\", \"revision\", \"rules\", \"accept_high_impact\"}. A change is described in
docs/palladiumctl.md.
";

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    let system = System::default();
    let result = match arguments.as_slice() {
        ["list"] => print(&system.discover()),
        ["show", filename] => system.show(filename).and_then(|profile| print(&profile)),
        ["features"] => system.coverage().and_then(|coverage| print(&coverage)),
        ["review"] => review(&system),
        ["apps"] => print(&system.applications()),
        ["activity"] => print(&system.activity()),
        ["setup"] => print(&system.setup()),
        ["sets"] => print(&system.sets()),
        ["change"] => read::<Change>().and_then(|change| system.authorize(&change)),
        ["mcp"] => serve(system),
        ["check"] => read::<Request>().and_then(|request| system.check(&request)),
        ["apply"] => read()
            .and_then(|request| system.apply(&request))
            .and_then(|profile| print(&profile)),
        _ => {
            let _ = io::stderr().write_all(USAGE.as_bytes());
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let _ = writeln!(io::stderr(), "{error}");
            ExitCode::FAILURE
        }
    }
}

/// Answers an MCP client, one message per line, until it closes the input.
fn serve(system: System) -> Result<(), Error> {
    let proposals = Proposals::of_user().ok_or_else(|| {
        Error::refused("Your home folder is unknown, so proposals have no place.")
    })?;
    let mut server = Server::new(system, proposals);
    for line in io::stdin().lock().split(b'\n') {
        // Text that is not UTF-8 must not end the connection.
        let line = String::from_utf8_lossy(&line?).into_owned();
        if line.trim().is_empty() {
            continue;
        }
        if let Some(answer) = server.answer(&line) {
            print(&answer)?;
        }
    }
    Ok(())
}

fn review(system: &System) -> Result<(), Error> {
    let rules: Vec<Rule> = read()?;
    print(&system.preview(&rules)?)
}

fn read<T: DeserializeOwned>() -> Result<T, Error> {
    let mut input = Vec::new();
    io::stdin().lock().read_to_end(&mut input)?;
    serde_json::from_slice(&input)
        .map_err(|error| Refusal::new(format!("Cannot read the input: {error}")).into())
}

fn print(value: &impl Serialize) -> Result<(), Error> {
    let mut output = io::stdout().lock();
    serde_json::to_writer(&mut output, value).map_err(io::Error::from)?;
    Ok(writeln!(output)?)
}
