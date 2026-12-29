//! The answers Windows' DNS client gives to programs, from the events it writes for tracing.

use std::io;
use std::net::IpAddr;
use std::sync::mpsc::SyncSender;
use std::thread::{self, JoinHandle};

use palladium_firewall::rules::domain;
use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_WMI_INSTANCE_NOT_FOUND};
use windows::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
    EVENT_RECORD, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW,
    EVENT_TRACE_LOGFILEW_0, EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE, ProcessTrace, StartTraceW,
    TRACE_LEVEL_VERBOSE, WNODE_FLAG_TRACED_GUID,
};
use windows::core::{GUID, HSTRING, PWSTR};

use crate::wfp::check;

const DNS_CLIENT: GUID = GUID::from_u128(0x1c95126e_7eea_49a9_a3fe_a378b03ddb4d);
const SESSION: &str = "Palladium Firewall DNS 048a8b3e-699a-4c80-8dc6-3c0ef7646cfe";
const SESSION_ID: GUID = GUID::from_u128(0x048a8b3e_699a_4c80_8dc6_3c0ef7646cfe);
/// The flush timer counts milliseconds.
const MILLISECONDS: u32 = 0x10;
/// How long an answer may wait before it is delivered. A program connects right after it.
const FLUSH: u32 = 1;
/// A query completed, an answer came from the cache, an answer came from a server.
const ANSWERS: [u16; 3] = [3008, 3018, 3020];
/// The numbers between the name and the answer in each of them.
const NUMBERS: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DnsAnswer {
    pub name: String,
    pub addresses: Vec<IpAddr>,
}

#[repr(C)]
struct Properties {
    head: EVENT_TRACE_PROPERTIES,
    name: [u16; 64],
}

impl Properties {
    fn new() -> Self {
        let mut properties = Self {
            head: EVENT_TRACE_PROPERTIES::default(),
            name: [0; 64],
        };
        let head = &mut properties.head;
        head.Wnode.BufferSize = size_of::<Self>() as u32;
        head.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        head.Wnode.Guid = SESSION_ID;
        // Times in the unit of QueryPerformanceCounter; nothing reads them.
        head.Wnode.ClientContext = 1;
        head.BufferSize = 64;
        head.LogFileMode = EVENT_TRACE_REAL_TIME_MODE | MILLISECONDS;
        head.FlushTimer = FLUSH;
        head.LoggerNameOffset = std::mem::offset_of!(Self, name) as u32;
        properties
    }
}

/// The service's DNS trace. Closing it ends the observer and releases its ETW session.
pub struct DnsWatch {
    session: CONTROLTRACE_HANDLE,
    trace: Option<PROCESSTRACE_HANDLE>,
    worker: Option<JoinHandle<()>>,
}

pub fn watch_dns(sender: SyncSender<DnsAnswer>) -> io::Result<DnsWatch> {
    let name = HSTRING::from(SESSION);
    let mut session = CONTROLTRACE_HANDLE::default();
    let mut properties = Properties::new();
    // SAFETY: the pointers are writable and the advertised size includes the name buffer.
    let mut started = unsafe { StartTraceW(&mut session, &name, &mut properties.head) };
    if started == ERROR_ALREADY_EXISTS {
        if !stop_owned(&name)? {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "The Palladium DNS trace name is already in use",
            ));
        }
        let mut properties = Properties::new();
        // SAFETY: the pointers are valid as for the original StartTraceW call.
        started = unsafe { StartTraceW(&mut session, &name, &mut properties.head) };
    }
    check(started.0)?;
    let mut watch = DnsWatch {
        session,
        trace: None,
        worker: None,
    };
    // SAFETY: the session is open and the provider GUID is valid for this call.
    let enabled = unsafe {
        EnableTraceEx2(
            session,
            &DNS_CLIENT,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_VERBOSE as u8,
            0,
            0,
            0,
            None,
        )
    };
    check(enabled.0)?;
    let sender = Box::new(sender);
    let mut session_name: Vec<u16> = SESSION.encode_utf16().chain([0]).collect();
    let mut source = EVENT_TRACE_LOGFILEW {
        LoggerName: PWSTR(session_name.as_mut_ptr()),
        Anonymous1: EVENT_TRACE_LOGFILEW_0 {
            ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
        },
        Anonymous2: EVENT_TRACE_LOGFILEW_1 {
            EventRecordCallback: Some(record),
        },
        Context: (&raw const *sender).cast_mut().cast(),
        ..Default::default()
    };
    // SAFETY: the source names a live real-time session and the callback context is stable.
    let trace = unsafe { OpenTraceW(&mut source) };
    if trace.Value == u64::MAX {
        return Err(io::Error::last_os_error());
    }
    watch.trace = Some(trace);
    watch.worker = Some(
        thread::Builder::new()
            .name("palladium-dns-trace".into())
            .spawn(move || {
                // SAFETY: the trace is live. The sender and name outlive all ProcessTrace callbacks.
                let _ = unsafe { ProcessTrace(&[trace], None, None) };
                drop((sender, session_name));
            })?,
    );
    Ok(watch)
}

pub(crate) fn cleanup() -> io::Result<()> {
    stop_owned(&HSTRING::from(SESSION)).map(|_| ())
}

fn stop_owned(name: &HSTRING) -> io::Result<bool> {
    let mut properties = Properties::new();
    let handle = CONTROLTRACE_HANDLE::default();
    // SAFETY: a zero handle queries by the NUL-terminated name, using the writable properties.
    let found = unsafe {
        ControlTraceW(
            handle,
            name,
            &mut properties.head,
            EVENT_TRACE_CONTROL_QUERY,
        )
    };
    if found == ERROR_WMI_INSTANCE_NOT_FOUND {
        return Ok(false);
    }
    check(found.0)?;
    if properties.head.Wnode.Guid != SESSION_ID {
        return Ok(false);
    }
    // SAFETY: the session has Palladium's exact name and GUID, and the properties remain valid.
    let stopped =
        unsafe { ControlTraceW(handle, name, &mut properties.head, EVENT_TRACE_CONTROL_STOP) };
    if stopped == ERROR_WMI_INSTANCE_NOT_FOUND {
        return Ok(false);
    }
    check(stopped.0)?;
    Ok(true)
}

impl Drop for DnsWatch {
    fn drop(&mut self) {
        let mut properties = Properties::new();
        // SAFETY: the control handle belongs to this watch and the properties are writable.
        let _ = unsafe {
            ControlTraceW(
                self.session,
                None,
                &mut properties.head,
                EVENT_TRACE_CONTROL_STOP,
            )
        };
        if let Some(trace) = self.trace {
            // SAFETY: Windows allows cancelling a real-time ProcessTrace from another thread.
            let _ = unsafe { CloseTrace(trace) };
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// ETW passes a live record and the callback context supplied to OpenTraceW.
unsafe extern "system" fn record(event: *mut EVENT_RECORD) {
    // SAFETY: ETW owns and retains the event and its data through this callback.
    let Some(event) = (unsafe { event.as_ref() }) else {
        return;
    };
    if event.UserData.is_null()
        || event.UserContext.is_null()
        || event.EventHeader.ProviderId != DNS_CLIENT
        || !ANSWERS.contains(&event.EventHeader.EventDescriptor.Id)
    {
        return;
    }
    // SAFETY: ETW supplies UserDataLength bytes and the context is the worker's SyncSender.
    let data = unsafe {
        std::slice::from_raw_parts(
            event.UserData.cast::<u8>(),
            usize::from(event.UserDataLength),
        )
    };
    if let Some(answer) = parse(data) {
        // SAFETY: the sender remains allocated throughout ProcessTrace.
        let sender = unsafe { &*event.UserContext.cast::<SyncSender<DnsAnswer>>() };
        let _ = sender.try_send(answer);
    }
}

/// The name, the numbers and the answer of an event.
fn parse(data: &[u8]) -> Option<DnsAnswer> {
    let (name, rest) = text(data)?;
    let (results, _) = text(rest.get(NUMBERS..)?)?;
    let addresses = addresses(&results);
    let name = domain(&name)?;
    if addresses.is_empty() {
        return None;
    }
    Some(DnsAnswer { name, addresses })
}

/// UTF-16 up to its zero, and what follows.
fn text(data: &[u8]) -> Option<(String, &[u8])> {
    let units: Vec<u16> = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|unit| u16::from_le_bytes(*unit))
        .take_while(|unit| *unit != 0)
        .collect();
    let rest = data.get(units.len() * 2 + 2..)?;
    Some((String::from_utf16_lossy(&units), rest))
}

/// `type:  5 edge.example.com;::ffff:192.0.2.7;2001:db8::7;` holds an alias and two addresses.
fn addresses(results: &str) -> Vec<IpAddr> {
    results
        .split(';')
        .filter_map(|result| result.trim().parse::<IpAddr>().ok())
        .map(|address| address.to_canonical())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_an_answer() {
        let wide = |text: &str| -> Vec<u8> {
            text.encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect()
        };
        let mut data = wide("WWW.Example.com");
        data.extend([0; NUMBERS]);
        data.extend(wide(
            "type:  5 edge.example.com;::ffff:192.0.2.7;2001:db8::7;",
        ));
        let answer = parse(&data).expect("answer");
        assert_eq!(answer.name, "www.example.com");
        assert_eq!(
            answer.addresses,
            [
                IpAddr::from([192, 0, 2, 7]),
                "2001:db8::7".parse::<IpAddr>().expect("address"),
            ]
        );
        assert!(parse(&data[..20]).is_none());
    }
}
