#[cfg(not(windows))]
compile_error!("locktrace only works on Windows");

mod etw;
mod report;
mod tracker;
mod win;

use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::thread;

use clap::{Parser, Subcommand};
use serde::Serialize;

use etw::{Session, StartError};
use tracker::{Event, Kind, Scope, Tracker, Update};
use win::PathResolver;

/// locktrace itself failed; anything else is the exit code of the command.
const EXIT_INTERNAL: u8 = 125;
const EXIT_NOT_FOUND: u8 = 127;

/// `watch` forgets finished conflicts this often, in 100 ns ticks.
const PRUNE_INTERVAL: i64 = 60 * 10_000_000;

/// Find out which process was locking a file, even after the lock is gone.
///
/// Needs an elevated terminal (Run as administrator).
#[derive(Parser)]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a command and report every file lock it ran into
    Run {
        /// Report lock failures of all processes, not just the command's own
        #[arg(long)]
        all: bool,
        /// Also write the report as JSON to this file
        #[arg(long, value_name = "FILE")]
        json: Option<PathBuf>,
        /// The command and its arguments
        #[arg(trailing_var_arg = true, required = true, value_name = "COMMAND")]
        command: Vec<OsString>,
    },
    /// Report file locks on the whole machine as they happen, until Ctrl+C
    Watch {
        /// Only report files at or below this path
        #[arg(long)]
        path: Option<PathBuf>,
        /// Print one JSON object per conflict instead of text
        #[arg(long)]
        json: bool,
    },
}

#[derive(Serialize)]
struct RunReport<'a> {
    exit_code: i32,
    events_lost: u32,
    conflicts: Vec<report::ConflictJson<'a>>,
}

fn main() -> ExitCode {
    let result = match Cli::parse().command {
        Cmd::Run { all, json, command } => run(all, json.as_deref(), &command),
        Cmd::Watch { path, json } => watch(path.as_deref(), json),
    };
    result.unwrap_or_else(|(code, message)| {
        eprintln!("locktrace: {message}");
        ExitCode::from(code)
    })
}

type Failure = (u8, String);

fn internal(message: impl Into<String>) -> Failure {
    (EXIT_INTERNAL, message.into())
}

impl From<StartError> for Failure {
    fn from(error: StartError) -> Self {
        internal(match error {
            StartError::NotElevated => "Windows only lets administrators trace file activity; \
                 run this in an elevated terminal"
                .to_owned(),
            StartError::Windows(call, code) => {
                format!(
                    "{call} failed: {}",
                    std::io::Error::from_raw_os_error(code as i32)
                )
            }
        })
    }
}

fn new_tracker(scope: Scope) -> Tracker<fn(&str) -> Vec<u32>> {
    let mut tracker = Tracker::new(std::process::id(), scope, win::users_of as fn(&str) -> _);
    for (pid, parent, name) in win::processes() {
        tracker.add_process(pid, parent, &name);
    }
    tracker
}

fn with_dos_path(resolver: &mut PathResolver, mut event: Event) -> Event {
    if let Kind::Open { path, .. } | Kind::Rename { target: path, .. } | Kind::Delete { path, .. } =
        &mut event.kind
    {
        *path = resolver.resolve(path);
    }
    event
}

fn run(all: bool, json: Option<&Path>, command: &[OsString]) -> Result<ExitCode, Failure> {
    let program = find_program(&command[0]).ok_or_else(|| {
        (
            EXIT_NOT_FOUND,
            format!("command not found: {}", command[0].display()),
        )
    })?;

    let session = Session::start()?;
    // The command gets Ctrl+C too; stay alive to report what it ran into.
    win::on_interrupt(|| {});
    // locktrace starts nothing but the command, so its descendants are the command's tree.
    let scope = Scope {
        descendants_of: (!all).then(std::process::id),
        under: None,
    };
    let mut tracker = new_tracker(scope);

    let (status, lost) = thread::scope(|threads| {
        let consumer = threads.spawn(|| {
            let mut resolver = PathResolver::new();
            session.consume(|event| {
                tracker.handle(with_dos_path(&mut resolver, event));
            })
        });
        let status = Command::new(&program).args(&command[1..]).status();
        let lost = session.stop();
        let consumed = consumer
            .join()
            .map_err(|_| internal("the event consumer panicked"))?;
        consumed?;
        let status =
            status.map_err(|e| internal(format!("cannot run {}: {e}", program.display())))?;
        Ok::<_, Failure>((status, lost))
    })?;

    let conflicts = &tracker.conflicts;
    let exit_code = status.code().unwrap_or(EXIT_INTERNAL.into());
    let mut out = String::from("\n");
    for conflict in conflicts.values() {
        out += &report::text(conflict);
        out.push('\n');
    }
    match conflicts.len() {
        0 => out += "locktrace: no file lock conflicts\n",
        1 => out += "locktrace: 1 file lock conflict\n",
        n => out += &format!("locktrace: {n} file lock conflicts\n"),
    }
    // stderr keeps the command's stdout clean for pipes.
    eprint!("{out}");
    warn_lost(lost);

    if let Some(path) = json {
        let report = RunReport {
            exit_code,
            events_lost: lost,
            conflicts: conflicts.values().map(report::json).collect(),
        };
        let text = serde_json::to_string_pretty(&report).expect("report is plain data");
        std::fs::write(path, text + "\n")
            .map_err(|e| internal(format!("cannot write {}: {e}", path.display())))?;
    }
    // ExitCode only holds a u8; Windows exit codes are 32 bits.
    std::process::exit(exit_code)
}

fn watch(path: Option<&Path>, json: bool) -> Result<ExitCode, Failure> {
    let under = match path {
        Some(path) => {
            let absolute = std::path::absolute(path)
                .map_err(|e| internal(format!("bad path {}: {e}", path.display())))?;
            Some(win::long_path(&absolute.to_string_lossy()))
        }
        None => None,
    };
    let session = Arc::new(Session::start()?);
    let stopper = Arc::clone(&session);
    let lost = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let lost_in_handler = Arc::clone(&lost);
    win::on_interrupt(move || {
        lost_in_handler.fetch_max(stopper.stop(), std::sync::atomic::Ordering::Relaxed);
    });
    let mut tracker = new_tracker(Scope {
        descendants_of: None,
        under,
    });
    let mut resolver = PathResolver::new();
    let mut stdout = std::io::stdout();
    eprintln!("locktrace: recording, press Ctrl+C to stop");

    let mut pruned = 0;
    session.consume(|event| {
        if event.time - pruned > PRUNE_INTERVAL {
            tracker.prune(pruned);
            pruned = event.time;
        }
        for update in tracker.handle(with_dos_path(&mut resolver, event)) {
            let line = match update {
                Update::New(i) if json => {
                    let object = report::json(&tracker.conflicts[&i]);
                    Some(serde_json::to_string(&object).expect("report is plain data") + "\n")
                }
                Update::New(i) => Some(report::text(&tracker.conflicts[&i]) + "\n"),
                Update::Released(..) if json => None,
                Update::Released(i, h) => {
                    let conflict = &tracker.conflicts[&i];
                    report::released_text(conflict, &conflict.holders[h]).map(|t| t + "\n")
                }
            };
            if let Some(line) = line
                && stdout
                    .write_all(line.as_bytes())
                    .and_then(|()| stdout.flush())
                    .is_err()
            {
                // The reader of our pipe is gone.
                session.stop();
            }
        }
    })?;
    warn_lost(lost.load(std::sync::atomic::Ordering::Relaxed));
    Ok(ExitCode::SUCCESS)
}

fn warn_lost(lost: u32) {
    if lost > 0 {
        eprintln!("locktrace: Windows dropped {lost} events, some holders may be missing");
    }
}

/// `Command` only finds `.exe` files by bare name; `npm`, `yarn` and friends are `.cmd`.
fn find_program(name: &OsString) -> Option<PathBuf> {
    let extensions = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
    let candidates = |base: PathBuf| {
        let exact = base.extension().is_some().then(|| base.clone());
        let extended = extensions
            .split(';')
            .filter(|e| !e.is_empty())
            .map(move |e| {
                let mut path = base.clone().into_os_string();
                path.push(e);
                PathBuf::from(path)
            });
        exact.into_iter().chain(extended).find(|p| p.is_file())
    };
    if Path::new(name).components().count() > 1 {
        return candidates(std::path::absolute(name).ok()?);
    }
    let path = std::env::var_os("PATH")?;
    let current = std::env::current_dir().ok();
    current
        .into_iter()
        .chain(std::env::split_paths(&path))
        .find_map(|dir| candidates(dir.join(name)))
}
