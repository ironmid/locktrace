//! Real-time ETW session on the kernel file and process providers.

use std::ffi::c_void;
use std::mem::{offset_of, size_of};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::null;

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_CANCELLED, ERROR_SUCCESS};
use windows_sys::Win32::System::Diagnostics::Etw::*;
use windows_sys::core::GUID;

use crate::tracker::{Event, Kind};
use crate::win::{process_alive, wide};

const KERNEL_FILE: GUID = GUID::from_u128(0xedd08927_9cc4_4e65_b970_c2560fb5c289);
const KERNEL_PROCESS: GUID = GUID::from_u128(0x22fb2cd6_0e7b_422b_a0c7_2fad1fd0e716);

// FILEIO | OP_END | CREATE | DELETE_PATH | RENAME_SETLINK_PATH
const FILE_KEYWORDS: u64 = 0x20 | 0x40 | 0x80 | 0x400 | 0x800;
const PROCESS_KEYWORDS: u64 = 0x10;

const SESSION_PREFIX: &str = "LockTrace-";
/// Missing from windows-sys; makes `FlushTimer` count milliseconds instead of seconds.
const EVENT_TRACE_USE_MS_FLUSH_TIMER: u32 = 0x10;
const FLUSH_MS: u32 = 100;
const NAME_CAPACITY: usize = 512;

#[repr(C)]
struct Properties {
    base: EVENT_TRACE_PROPERTIES,
    name: [u16; NAME_CAPACITY],
    log_file: [u16; NAME_CAPACITY],
}

impl Properties {
    fn new() -> Self {
        // SAFETY: plain C data, all-zero is valid.
        let mut p: Self = unsafe { std::mem::zeroed() };
        p.base.Wnode.BufferSize = size_of::<Self>() as u32;
        p.base.LoggerNameOffset = offset_of!(Self, name) as u32;
        p.base.LogFileNameOffset = offset_of!(Self, log_file) as u32;
        p
    }
}

pub enum StartError {
    NotElevated,
    Windows(&'static str, u32),
}

/// Recording starts at `start` and events are buffered until `consume` drains them.
pub struct Session {
    handle: CONTROLTRACE_HANDLE,
    name: Vec<u16>,
}

impl Session {
    pub fn start() -> Result<Self, StartError> {
        stop_orphans();
        let name = wide(&format!("{SESSION_PREFIX}{}", std::process::id()));
        let mut p = Properties::new();
        p.base.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        p.base.Wnode.ClientContext = 1; // QPC timestamps
        p.base.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_USE_MS_FLUSH_TIMER;
        p.base.FlushTimer = FLUSH_MS;
        p.base.BufferSize = 256; // KB
        p.base.MinimumBuffers = 32;
        p.base.MaximumBuffers = 256;
        let mut handle = CONTROLTRACE_HANDLE::default();
        // SAFETY: `p` and `name` outlive the call; offsets point inside `p`.
        let code = unsafe { StartTraceW(&mut handle, name.as_ptr(), &mut p.base) };
        check("StartTrace", code)?;
        let session = Self { handle, name };
        session.enable(&KERNEL_PROCESS, PROCESS_KEYWORDS)?;
        session.enable(&KERNEL_FILE, FILE_KEYWORDS)?;
        Ok(session)
    }

    fn enable(&self, provider: &GUID, keywords: u64) -> Result<(), StartError> {
        // SAFETY: the session handle is live and the filter is absent.
        let code = unsafe {
            EnableTraceEx2(
                self.handle,
                provider,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION as u8,
                keywords,
                0,
                0,
                null(),
            )
        };
        check("EnableTraceEx2", code)
    }

    /// Blocks, delivering events in order, until the session is stopped.
    pub fn consume(&self, mut sink: impl FnMut(Event)) -> Result<(), StartError> {
        let mut context: &mut dyn FnMut(Event) = &mut sink;
        let mut name = self.name.clone();
        // SAFETY: plain C data, all-zero is valid.
        let mut log: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
        log.LoggerName = name.as_mut_ptr();
        log.Anonymous1.ProcessTraceMode =
            PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        log.Anonymous2.EventRecordCallback = Some(on_event);
        log.Context = (&raw mut context).cast();
        // SAFETY: `context` and `name` outlive ProcessTrace, which only calls back on this thread.
        unsafe {
            let trace = OpenTraceW(&mut log);
            if trace.Value == u64::MAX {
                let code = std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
                return check("OpenTrace", code);
            }
            let code = ProcessTrace(&trace, 1, null(), null());
            CloseTrace(trace);
            if code == ERROR_CANCELLED {
                Ok(())
            } else {
                check("ProcessTrace", code)
            }
        }
    }

    /// Flushes and ends the session; `consume` returns once the tail is delivered.
    /// Yields how many events Windows dropped.
    pub fn stop(&self) -> u32 {
        let mut p = Properties::new();
        // SAFETY: `p` is a valid output buffer; stopping twice only returns an error.
        unsafe {
            ControlTraceW(self.handle, null(), &mut p.base, EVENT_TRACE_CONTROL_FLUSH);
            ControlTraceW(self.handle, null(), &mut p.base, EVENT_TRACE_CONTROL_STOP);
        }
        p.base.EventsLost + p.base.RealTimeBuffersLost
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stop();
    }
}

fn check(call: &'static str, code: u32) -> Result<(), StartError> {
    match code {
        ERROR_SUCCESS => Ok(()),
        ERROR_ACCESS_DENIED => Err(StartError::NotElevated),
        code => Err(StartError::Windows(call, code)),
    }
}

/// ETW sessions outlive a killed process and Windows only allows 64 of them.
fn stop_orphans() {
    let mut buffers: Vec<Properties> = (0..64).map(|_| Properties::new()).collect();
    let mut pointers: Vec<*mut EVENT_TRACE_PROPERTIES> =
        buffers.iter_mut().map(|p| (&raw mut *p).cast()).collect();
    let mut count = 0;
    // SAFETY: 64 properly initialised property buffers, as announced.
    if unsafe { QueryAllTracesW(pointers.as_mut_ptr(), 64, &mut count) } != ERROR_SUCCESS {
        return;
    }
    for p in buffers.iter().take(count as usize) {
        let end = p.name.iter().position(|c| *c == 0).unwrap_or(NAME_CAPACITY);
        let name = String::from_utf16_lossy(&p.name[..end]);
        let owner = name
            .strip_prefix(SESSION_PREFIX)
            .and_then(|pid| pid.parse().ok());
        if owner.is_some_and(|pid| !process_alive(pid)) {
            let mut out = Properties::new();
            // SAFETY: valid name and output buffer.
            unsafe {
                ControlTraceW(
                    CONTROLTRACE_HANDLE::default(),
                    wide(&name).as_ptr(),
                    &mut out.base,
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
        }
    }
}

unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    // SAFETY: ETW passes a valid record; UserContext is the sink installed by `consume`.
    let (record, sink) = unsafe {
        let record = &*record;
        (
            record,
            &mut *record.UserContext.cast::<&mut dyn FnMut(Event)>(),
        )
    };
    let data = if record.UserDataLength == 0 {
        &[]
    } else {
        // SAFETY: ETW guarantees UserDataLength readable bytes.
        unsafe {
            std::slice::from_raw_parts(
                record.UserData.cast_const().cast::<u8>(),
                record.UserDataLength as usize,
            )
        }
    };
    let header = &record.EventHeader;
    let (id, version) = (header.EventDescriptor.Id, header.EventDescriptor.Version);
    let provider = &header.ProviderId;
    let kind = if same_guid(provider, &KERNEL_FILE) {
        decode_file(id, version, data)
    } else if same_guid(provider, &KERNEL_PROCESS) {
        decode_process(id, version, data)
    } else {
        None
    };
    if let Some(kind) = kind {
        let event = Event {
            time: header.TimeStamp,
            pid: header.ProcessId,
            kind,
        };
        // Unwinding into ETW is undefined behaviour.
        if catch_unwind(AssertUnwindSafe(|| sink(event))).is_err() {
            std::process::abort();
        }
    }
}

fn same_guid(a: &GUID, b: &GUID) -> bool {
    (a.data1, a.data2, a.data3, a.data4) == (b.data1, b.data2, b.data3, b.data4)
}

/// Event payloads are packed, little-endian, with 64-bit pointers on x64 and ARM64.
struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn skip(&mut self, n: usize) -> Option<()> {
        self.0 = self.0.get(n..)?;
        Some(())
    }
    fn u32(&mut self) -> Option<u32> {
        let (head, tail) = self.0.split_first_chunk()?;
        self.0 = tail;
        Some(u32::from_le_bytes(*head))
    }
    fn ptr(&mut self) -> Option<u64> {
        let (head, tail) = self.0.split_first_chunk()?;
        self.0 = tail;
        Some(u64::from_le_bytes(*head))
    }
    fn string(&mut self) -> String {
        let units: Vec<u16> = self
            .0
            .as_chunks()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .take_while(|c| *c != 0)
            .collect();
        String::from_utf16_lossy(&units)
    }
}

/// Layouts from the Microsoft-Windows-Kernel-File manifest. Version 0 carries a pointer-sized
/// ThreadId right after the IRP; version 1 moves it further back as a u32.
fn decode_file(id: u16, version: u8, data: &[u8]) -> Option<Kind> {
    let mut r = Reader(data);
    let irp = r.ptr()?;
    if id == 24 {
        r.skip(8)?; // ExtraInformation
        return Some(Kind::OpEnd {
            irp,
            status: r.u32()?,
        });
    }
    let thread_after = if version == 0 {
        r.skip(8)?;
        0
    } else {
        4
    };
    let file = r.ptr()?;
    match id {
        12 => {
            r.skip(thread_after + 8)?; // CreateOptions, CreateAttributes
            let share = r.u32()?;
            Some(Kind::Open {
                irp,
                file,
                share,
                path: r.string(),
            })
        }
        13 => Some(Kind::Cleanup { file }),
        26 | 27 => {
            r.skip(16 + thread_after + 4)?; // FileKey, ExtraInformation, InfoClass
            let path = r.string();
            Some(if id == 26 {
                Kind::Delete { irp, file, path }
            } else {
                Kind::Rename {
                    irp,
                    file,
                    target: path,
                }
            })
        }
        _ => None,
    }
}

fn decode_process(id: u16, version: u8, data: &[u8]) -> Option<Kind> {
    let mut r = Reader(data);
    let pid = r.u32()?;
    match id {
        1 => {
            let sequenced = version >= 3;
            r.skip(if sequenced { 16 } else { 8 })?; // [sequence], CreateTime
            let parent = r.u32()?;
            if sequenced {
                r.skip(8 + 16)?; // sequence, SessionID, Flags, elevation type, is elevated
                let sub_authorities = *r.0.get(1)? as usize;
                r.skip(8 + 4 * sub_authorities)?; // MandatoryLabel SID
            } else {
                r.skip(if version == 0 { 4 } else { 8 })?; // SessionID, [Flags]
            }
            Some(Kind::ProcessStart {
                pid,
                parent,
                image: r.string(),
            })
        }
        2 => Some(Kind::ProcessEnd { pid }),
        _ => None,
    }
}

const _: () = assert!(
    size_of::<*const c_void>() == 8,
    "locktrace needs a 64-bit target"
);

#[cfg(test)]
mod tests {
    use super::*;

    fn text(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }
    fn p(v: u64) -> Vec<u8> {
        v.to_le_bytes().to_vec()
    }
    fn d(v: u32) -> Vec<u8> {
        v.to_le_bytes().to_vec()
    }

    #[test]
    fn both_create_layouts_decode_the_same() {
        let path = r"\Device\X\Işık";
        let expected = Some(Kind::Open {
            irp: 1,
            file: 2,
            share: 5,
            path: path.into(),
        });
        let v0 = [p(1), p(9), p(2), d(8), d(8), d(5), text(path)].concat();
        let v1 = [p(1), p(2), d(9), d(8), d(8), d(5), text(path)].concat();
        assert_eq!(decode_file(12, 0, &v0), expected);
        assert_eq!(decode_file(12, 1, &v1), expected);
        assert_eq!(decode_file(12, 1, &v1[..20]), None);
    }

    #[test]
    fn process_start_skips_the_variable_length_sid() {
        let expected = Some(Kind::ProcessStart {
            pid: 7,
            parent: 3,
            image: "a.exe".into(),
        });
        let sid = [vec![1, 2, 0, 0, 0, 0, 0, 16], d(0), d(0)].concat();
        let v4 = [
            d(7),
            p(0),
            p(0),
            d(3),
            p(0),
            d(1),
            d(0),
            d(1),
            d(0),
            sid,
            text("a.exe"),
        ];
        assert_eq!(decode_process(1, 4, &v4.concat()), expected);
        let v1 = [d(7), p(0), d(3), d(1), d(0), text("a.exe")];
        assert_eq!(decode_process(1, 1, &v1.concat()), expected);
    }
}
