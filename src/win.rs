//! Small safe wrappers around the Win32 calls the rest of the program needs.

use std::collections::HashMap;
use std::ptr::null;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_MORE_DATA, ERROR_SUCCESS, FILETIME, INVALID_HANDLE_VALUE, SYSTEMTIME,
    WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{GetLongPathNameW, QueryDosDeviceW};
use windows_sys::Win32::System::Console::SetConsoleCtrlHandler;
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::RestartManager::{
    CCH_RM_SESSION_KEY, RM_PROCESS_INFO, RmEndSession, RmGetList, RmRegisterResources,
    RmStartSession,
};
use windows_sys::Win32::System::Threading::{
    OpenProcess, PROCESS_SYNCHRONIZE, WaitForSingleObject,
};
use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
use windows_sys::core::BOOL;

pub fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn until_nul(units: &[u16]) -> String {
    let end = units.iter().position(|c| *c == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

pub fn process_alive(pid: u32) -> bool {
    // SAFETY: the handle is checked before use and closed once.
    unsafe {
        let handle = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            return false;
        }
        let running = WaitForSingleObject(handle, 0) == WAIT_TIMEOUT;
        CloseHandle(handle);
        running
    }
}

/// Every running process as (pid, parent, image name).
pub fn processes() -> Vec<(u32, u32, String)> {
    let mut found = Vec::new();
    // SAFETY: `entry.dwSize` is set as the API requires; the snapshot is closed once.
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return found;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snapshot, &mut entry);
        while more != 0 {
            let name = until_nul(&entry.szExeFile);
            found.push((entry.th32ProcessID, entry.th32ParentProcessID, name));
            more = Process32NextW(snapshot, &mut entry);
        }
        CloseHandle(snapshot);
    }
    found
}

/// PIDs using `path` right now, including processes running it as an executable or DLL.
/// Restart Manager only knows files, so directories always yield nothing.
pub fn users_of(path: &str) -> Vec<u32> {
    let path = wide(path);
    let mut session = 0;
    let mut session_key = [0u16; CCH_RM_SESSION_KEY as usize + 1];
    // SAFETY: buffers match the announced lengths; the session is ended on every path.
    unsafe {
        if RmStartSession(&mut session, 0, session_key.as_mut_ptr()) != ERROR_SUCCESS {
            return Vec::new();
        }
        let mut list: Vec<RM_PROCESS_INFO> = Vec::new();
        if RmRegisterResources(session, 1, &path.as_ptr(), 0, null(), 0, null()) == ERROR_SUCCESS {
            // The list can grow between calls; a few rounds always settle it.
            for _ in 0..4 {
                let (mut needed, mut reasons) = (0, 0);
                let mut count = list.len() as u32;
                let buffer = list.as_mut_ptr();
                match RmGetList(session, &mut needed, &mut count, buffer, &mut reasons) {
                    ERROR_MORE_DATA => {
                        list.resize_with(needed as usize + 4, RM_PROCESS_INFO::default)
                    }
                    code => {
                        list.truncate(if code == ERROR_SUCCESS {
                            count as usize
                        } else {
                            0
                        });
                        break;
                    }
                }
            }
        }
        RmEndSession(session);
        list.iter().map(|info| info.Process.dwProcessId).collect()
    }
}

/// Turns kernel paths into the paths people type.
pub struct PathResolver {
    /// (`\Device\HarddiskVolume3`, `C:`)
    drives: Vec<(String, String)>,
    long_dirs: HashMap<String, String>,
}

impl PathResolver {
    pub fn new() -> Self {
        let mut drives = Vec::new();
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:", letter as char);
            let mut buffer = [0u16; 512];
            // SAFETY: the buffer length is passed along.
            let n = unsafe {
                QueryDosDeviceW(
                    wide(&drive).as_ptr(),
                    buffer.as_mut_ptr(),
                    buffer.len() as u32,
                )
            };
            if n > 0 {
                drives.push((until_nul(&buffer), drive));
            }
        }
        Self {
            drives,
            long_dirs: HashMap::new(),
        }
    }

    pub fn resolve(&mut self, kernel_path: &str) -> String {
        let path = self.to_dos(kernel_path);
        if path.contains('~') {
            self.expand_short_dirs(path)
        } else {
            path
        }
    }

    fn to_dos(&self, kernel_path: &str) -> String {
        let trimmed = kernel_path.strip_prefix(r"\??\").unwrap_or(kernel_path);
        let path = trimmed.strip_suffix('\\').unwrap_or(trimmed);
        for (device, drive) in &self.drives {
            if let Some(rest) = path.strip_prefix(device.as_str())
                && (rest.is_empty() || rest.starts_with('\\'))
            {
                return format!("{drive}{}", if rest.is_empty() { r"\" } else { rest });
            }
        }
        match path.strip_prefix(r"\Device\Mup\") {
            Some(share) => format!(r"\\{share}"),
            None => path.to_owned(),
        }
    }

    /// `C:\Users\RUNNER~1\x` and `C:\Users\runneradmin\x` must compare equal.
    fn expand_short_dirs(&mut self, path: String) -> String {
        let Some((dir, name)) = path.rsplit_once('\\') else {
            return path;
        };
        if !dir.contains('~') {
            return path;
        }
        let long = self
            .long_dirs
            .entry(dir.to_owned())
            .or_insert_with(|| long_path(dir));
        format!(r"{long}\{name}")
    }
}

pub fn long_path(path: &str) -> String {
    let mut buffer = vec![0u16; 32_768];
    // SAFETY: the buffer length is passed along.
    let n = unsafe {
        GetLongPathNameW(
            wide(path).as_ptr(),
            buffer.as_mut_ptr(),
            buffer.len() as u32,
        )
    } as usize;
    if n == 0 || n > buffer.len() {
        path.to_owned()
    } else {
        String::from_utf16_lossy(&buffer[..n])
    }
}

fn system_time(filetime: i64) -> SYSTEMTIME {
    let ft = FILETIME {
        dwLowDateTime: filetime as u32,
        dwHighDateTime: (filetime >> 32) as u32,
    };
    let mut st = SYSTEMTIME::default();
    // SAFETY: both pointers are valid.
    unsafe { FileTimeToSystemTime(&ft, &mut st) };
    st
}

pub fn utc_timestamp(filetime: i64) -> String {
    let t = system_time(filetime);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds
    )
}

pub fn local_clock(filetime: i64) -> String {
    let utc = system_time(filetime);
    let mut t = utc;
    // SAFETY: a null time zone means the current one.
    unsafe { SystemTimeToTzSpecificLocalTime(null(), &utc, &mut t) };
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        t.wHour, t.wMinute, t.wSecond, t.wMilliseconds
    )
}

static ON_INTERRUPT: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

/// Runs `action` instead of dying on Ctrl+C, Ctrl+Break or console close.
pub fn on_interrupt(action: impl Fn() + Send + Sync + 'static) {
    unsafe extern "system" fn handler(_: u32) -> BOOL {
        if let Some(action) = ON_INTERRUPT.get() {
            action();
        }
        1
    }
    if ON_INTERRUPT.set(Box::new(action)).is_ok() {
        // SAFETY: the handler is a static function.
        unsafe { SetConsoleCtrlHandler(Some(handler), 1) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_paths_become_dos_paths() {
        let mut r = PathResolver {
            drives: vec![
                (r"\Device\HarddiskVolume1".into(), "D:".into()),
                (r"\Device\HarddiskVolume12".into(), "C:".into()),
            ],
            long_dirs: HashMap::new(),
        };
        assert_eq!(r.resolve(r"\Device\HarddiskVolume12\a\b"), r"C:\a\b");
        assert_eq!(r.resolve(r"\Device\HarddiskVolume12\a\"), r"C:\a");
        assert_eq!(r.resolve(r"\Device\HarddiskVolume12\"), r"C:\");
        assert_eq!(r.resolve(r"\Device\Mup\srv\share\f"), r"\\srv\share\f");
        assert_eq!(r.resolve(r"\Device\NamedPipe\x"), r"\Device\NamedPipe\x");
    }

    #[test]
    fn restart_manager_sees_an_open_file() {
        let path = std::env::temp_dir().join(format!("locktrace-rm-{}", std::process::id()));
        let file = std::fs::File::create(&path).unwrap();
        assert_eq!(users_of(path.to_str().unwrap()), [std::process::id()]);
        drop(file);
        assert!(users_of(path.to_str().unwrap()).is_empty());
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn timestamps_format_from_filetime() {
        assert_eq!(
            utc_timestamp(116_444_736_000_000_000 + 1_230_000),
            "1970-01-01T00:00:00.123Z"
        );
    }
}
