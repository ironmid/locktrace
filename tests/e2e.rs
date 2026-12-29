//! Real locks, real ETW session. Needs an elevated terminal:
//!
//!     cargo test --test e2e -- --ignored
//!
//! Lines marked HELPER are not tests: locktrace runs this executable as its command.

use std::fs::{self, File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::Duration;

use serde_json::Value;

const HOLD_MS: u64 = 1_500;

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("locktrace-{}-{name}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn file(&self, name: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "x").unwrap();
        path
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn open_sharing(path: &Path, share: u32) -> File {
    OpenOptions::new()
        .read(true)
        .share_mode(share)
        .open(path)
        .unwrap()
}

/// Runs `helper` below in a fresh process under locktrace.
fn trace(dir: &Dir, flags: &[&str], helper: &str, paths: &[&Path]) -> (Output, Value) {
    let exe = std::env::current_exe().unwrap();
    let mut args = vec![exe.as_os_str().to_owned()];
    args.extend(["--exact", helper, "--ignored", "--nocapture"].map(Into::into));
    trace_command(dir, flags, &args, paths)
}

fn trace_command(
    dir: &Dir,
    flags: &[&str],
    command: &[std::ffi::OsString],
    paths: &[&Path],
) -> (Output, Value) {
    let json = dir.0.join("report.json");
    let output = Command::new(env!("CARGO_BIN_EXE_locktrace"))
        .arg("run")
        .args(flags)
        .arg("--json")
        .arg(&json)
        .arg("--")
        .args(command)
        .env("LT_PATHS", std::env::join_paths(paths).unwrap())
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stderr).into_owned();
    println!("{text}");
    let report = fs::read_to_string(&json).unwrap_or_else(|_| panic!("no report: {text}"));
    let report: Value = serde_json::from_str(&report).unwrap();
    assert_eq!(report["events_lost"], 0);
    (output, report)
}

fn conflicts_on<'a>(report: &'a Value, path: &Path) -> Vec<&'a Value> {
    let path = path.to_str().unwrap().to_lowercase();
    let all = report["conflicts"].as_array().unwrap();
    all.iter()
        .filter(|c| c["path"].as_str().unwrap().to_lowercase() == path)
        .collect()
}

fn helper_paths() -> Vec<PathBuf> {
    std::env::split_paths(&std::env::var_os("LT_PATHS").expect("helpers only run under locktrace"))
        .collect()
}

fn in_helper() -> bool {
    std::env::var_os("LT_PATHS").is_some()
}

/// Starts a process that holds `path` exclusively for a while, and waits until it does.
fn spawn_holder(path: &Path) -> Child {
    let script = format!(
        "$h=[IO.File]::Open('{}','Open','Read','None');'ready';Start-Sleep -m {HOLD_MS};$h.Close()",
        path.display()
    );
    let mut child = Command::new("powershell")
        .args(["-NoProfile", "-Command", &script])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let stdout = child.stdout.take().unwrap();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(stdout), &mut line).unwrap();
    assert_eq!(line.trim(), "ready");
    child
}

#[test]
#[ignore = "HELPER"]
fn helper_retry_against_holder() {
    if !in_helper() {
        return;
    }
    let path = &helper_paths()[0];
    let mut holder = spawn_holder(path);
    let mut failures = 0;
    while fs::remove_file(path).is_err() {
        failures += 1;
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(failures > 1);
    holder.wait().unwrap();
}

#[test]
#[ignore = "HELPER"]
fn helper_remove_file() {
    if in_helper() {
        let _ = fs::remove_file(&helper_paths()[0]);
    }
}

#[test]
#[ignore = "HELPER"]
fn helper_remove_dir_all() {
    if in_helper() {
        let _ = fs::remove_dir_all(&helper_paths()[0]);
    }
}

#[test]
#[ignore = "HELPER"]
fn helper_rename() {
    if in_helper() {
        let paths = helper_paths();
        let _held = paths.get(2).map(|p| open_sharing(p, 7));
        assert!(fs::rename(&paths[0], &paths[1]).is_err());
    }
}

#[test]
#[ignore = "needs elevation"]
fn traced_holder_with_retries_and_release_time() {
    let dir = Dir::new("Şükrü Işık");
    let path = dir.file("çıktı.dll");
    let (output, report) = trace(&dir, &[], "helper_retry_against_holder", &[&path]);
    assert!(output.status.success());
    let hits = conflicts_on(&report, &path);
    assert_eq!(hits.len(), 1, "{report:#}");
    assert_eq!(hits[0]["status"], "SHARING_VIOLATION");
    assert!(hits[0]["count"].as_u64().unwrap() > 1);
    let holders = hits[0]["holders"].as_array().unwrap();
    assert_eq!(holders.len(), 1, "{report:#}");
    assert_eq!(holders[0]["name"], "powershell.exe");
    assert_eq!(holders[0]["confidence"], "likely");
    assert_eq!(holders[0]["share"], "nothing");
    assert!(holders[0]["released"].as_str() > hits[0]["last"].as_str());
}

#[test]
#[ignore = "needs elevation"]
fn holder_from_before_the_recording() {
    let dir = Dir::new("before");
    let path = dir.file("a.txt");
    let _held = open_sharing(&path, 0);
    let (_, report) = trace(&dir, &[], "helper_remove_file", &[&path]);
    let holder = &conflicts_on(&report, &path)[0]["holders"][0];
    assert_eq!(holder["pid"], std::process::id());
    assert_eq!(holder["confidence"], "live");
}

#[test]
#[ignore = "needs elevation"]
fn recursive_delete_reports_the_locked_child() {
    let dir = Dir::new("tree");
    let path = dir.file(r"tree\sub\a.txt");
    let _held = open_sharing(&path, 0);
    let (_, report) = trace(&dir, &[], "helper_remove_dir_all", &[&dir.0.join("tree")]);
    let hits = conflicts_on(&report, &path);
    assert_eq!(hits.len(), 1, "{report:#}");
    assert_eq!(hits[0]["holders"][0]["pid"], std::process::id());
}

#[test]
#[ignore = "needs elevation"]
fn replacing_an_open_file() {
    let dir = Dir::new("replace");
    let (from, to) = (dir.file("new.txt"), dir.file("old.txt"));
    let _held = open_sharing(&to, 3);
    let (_, report) = trace(&dir, &[], "helper_rename", &[&from, &to]);
    let hits = conflicts_on(&report, &to);
    assert_eq!(hits.len(), 1, "{report:#}");
    assert_eq!(hits[0]["holders"][0]["pid"], std::process::id());
}

#[test]
#[ignore = "needs elevation"]
fn renaming_a_directory_with_an_open_child() {
    let dir = Dir::new("rename-dir");
    let child = dir.file(r"pkg\a.js");
    let (from, to) = (dir.0.join("pkg"), dir.0.join("pkg2"));
    let (_, report) = trace(&dir, &[], "helper_rename", &[&from, &to, &child]);
    let hits = conflicts_on(&report, &to);
    assert_eq!(hits.len(), 1, "{report:#}");
    assert_eq!(hits[0]["operation"], "rename");
    assert!(hits[0]["source"].as_str().unwrap().ends_with(r"\pkg"));
    let holder = &hits[0]["holders"][0];
    assert!(holder["path"].as_str().unwrap().ends_with(r"pkg\a.js"));
    assert_eq!(holder["pid"], hits[0]["victim"]["pid"]);
}

#[test]
#[ignore = "needs elevation"]
fn deleting_a_running_executable() {
    let dir = Dir::new("exe");
    let exe = dir.0.join("sleeper.exe");
    fs::copy(r"C:\Windows\System32\PING.EXE", &exe).unwrap();
    let mut running = Command::new(&exe)
        .args(["-n", "60", "127.0.0.1"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let (_, report) = trace(&dir, &[], "helper_remove_file", &[&exe]);
    let pid = running.id();
    running.kill().unwrap();
    running.wait().unwrap();
    let hits = conflicts_on(&report, &exe);
    assert_eq!(hits.len(), 1, "{report:#}");
    assert_eq!(hits[0]["holders"][0]["pid"], pid);
}

#[test]
#[ignore = "needs elevation"]
fn a_read_only_file_is_not_a_lock() {
    let dir = Dir::new("read-only");
    let path = dir.file("a.txt");
    let attrib = |flag| {
        Command::new("attrib")
            .arg(flag)
            .arg(&path)
            .status()
            .unwrap()
    };
    attrib("+r");
    let command = ["cmd", "/c", "del", path.to_str().unwrap()].map(Into::into);
    let (_, report) = trace_command(&dir, &[], &command, &[]);
    assert!(path.exists());
    assert!(conflicts_on(&report, &path).is_empty(), "{report:#}");
    attrib("-r");
}

#[test]
#[ignore = "needs elevation"]
fn other_processes_only_show_up_with_all() {
    let dir = Dir::new("scope");
    let path = dir.file("a.txt");
    let _held = open_sharing(&path, 0);
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                assert!(File::open(&path).is_err());
                std::thread::sleep(Duration::from_millis(20));
            }
        });
        let sleep = ["ping", "-n", "2", "127.0.0.1"].map(Into::into);
        let (_, own) = trace_command(&dir, &[], &sleep, &[]);
        let (_, all) = trace_command(&dir, &["--all"], &sleep, &[]);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        assert!(conflicts_on(&own, &path).is_empty(), "{own:#}");
        assert_eq!(conflicts_on(&all, &path).len(), 1, "{all:#}");
    });
}

#[test]
#[ignore = "needs elevation"]
fn passes_through_exit_code_and_stdout() {
    let dir = Dir::new("exit");
    let command = ["cmd", "/c", "echo hello& exit 7"].map(Into::into);
    let (output, report) = trace_command(&dir, &[], &command, &[]);
    assert_eq!(output.status.code(), Some(7));
    assert_eq!(output.stdout, b"hello\r\n");
    assert_eq!(report["exit_code"], 7);
}

#[test]
fn unknown_commands_exit_127() {
    let output = Command::new(env!("CARGO_BIN_EXE_locktrace"))
        .args(["run", "--", "locktrace-no-such-command"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(127));
}
