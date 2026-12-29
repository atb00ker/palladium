//! WFP Activity events exposed by the machine's existing event settings.

use std::ffi::c_void;
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::ptr::null_mut;
use std::sync::mpsc::SyncSender;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_IP_VERSION_V4, FWP_IP_VERSION_V6, FWP_UINT32, FWPM_ENGINE_COLLECT_NET_EVENTS,
    FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS, FWPM_ENGINE_OPTION, FWPM_NET_EVENT_FLAG_APP_ID_SET,
    FWPM_NET_EVENT_FLAG_IP_VERSION_SET, FWPM_NET_EVENT_FLAG_PACKAGE_ID_SET,
    FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET, FWPM_NET_EVENT_HEADER2,
    FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW, FWPM_NET_EVENT_SUBSCRIPTION0,
    FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW, FWPM_NET_EVENT_TYPE_CLASSIFY_DROP, FWPM_NET_EVENT2,
    FwpmEngineGetOption0, FwpmFreeMemory0, FwpmNetEventSubscribe1, FwpmNetEventUnsubscribe0,
};
use windows::Win32::Security::{GetLengthSid, PSID};

use crate::filters::Identity;
use crate::wfp::{Engine, Lifetime, check};

#[derive(Debug)]
pub struct ConnectionEvent {
    pub filter: u64,
    pub address: IpAddr,
    pub allowed: bool,
    program: Option<Vec<u8>>,
    package: Option<Vec<u32>>,
}

impl ConnectionEvent {
    pub(crate) fn identity(&self, applications: &[Identity]) -> Option<usize> {
        self.package
            .as_ref()
            .and_then(|id| {
                applications
                    .iter()
                    .position(|app| matches!(app, Identity::Package(candidate) if candidate == id))
            })
            .or_else(|| {
                self.program.as_ref().and_then(|id| {
                    applications.iter().position(
                        |app| matches!(app, Identity::Program(candidate) if candidate == id),
                    )
                })
            })
    }
}

pub struct ConnectionWatch {
    engine: Engine,
    subscription: HANDLE,
    sender: Option<Box<SyncSender<ConnectionEvent>>>,
    allowed: bool,
}

impl ConnectionWatch {
    /// Whether this machine is configured to collect classify-allow events at subscription time.
    pub fn allowed_supported(&self) -> bool {
        self.allowed
    }
}

pub fn watch_connections(sender: SyncSender<ConnectionEvent>) -> io::Result<ConnectionWatch> {
    let engine = Engine::open(Lifetime::Persistent)?;
    if option(&engine, FWPM_ENGINE_COLLECT_NET_EVENTS)? == 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "WFP connection events are disabled",
        ));
    }
    let allowed = option(&engine, FWPM_ENGINE_NET_EVENT_MATCH_ANY_KEYWORDS)
        .is_ok_and(|flags| flags & FWPM_NET_EVENT_KEYWORD_CLASSIFY_ALLOW != 0);
    let sender = Box::new(sender);
    let mut subscription = HANDLE::default();
    // SAFETY: the stable callback context remains owned until unsubscription completes.
    check(unsafe {
        FwpmNetEventSubscribe1(
            engine.handle,
            &FWPM_NET_EVENT_SUBSCRIPTION0::default(),
            Some(receive),
            Some((&raw const *sender).cast()),
            &mut subscription,
        )
    })?;
    Ok(ConnectionWatch {
        engine,
        subscription,
        sender: Some(sender),
        allowed,
    })
}

impl Drop for ConnectionWatch {
    fn drop(&mut self) {
        // SAFETY: the subscription belongs to this engine. Unsubscribe waits for callbacks.
        if unsafe { FwpmNetEventUnsubscribe0(self.engine.handle, self.subscription) } != 0
            && let Some(sender) = self.sender.take()
        {
            // Preserve the context if Windows could not confirm that callbacks ended.
            Box::leak(sender);
        }
    }
}

fn option(engine: &Engine, option: FWPM_ENGINE_OPTION) -> io::Result<u32> {
    let mut value = null_mut();
    // SAFETY: the engine handle and the out pointer are valid.
    check(unsafe { FwpmEngineGetOption0(engine.handle, option, &mut value) })?;
    // SAFETY: Windows allocates the result. The type identifies the active union member.
    unsafe {
        let result = if (*value).r#type == FWP_UINT32 {
            Ok((*value).Anonymous.uint32)
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Unexpected WFP event option type",
            ))
        };
        FwpmFreeMemory0((&raw mut value).cast());
        result
    }
}

/// The event and context are provided by WFP and valid for this callback.
unsafe extern "system" fn receive(context: *mut c_void, event: *const FWPM_NET_EVENT2) {
    // SAFETY: the event type selects a union member; WFP owns all event data through the call.
    let Some(event) = (unsafe { event.as_ref() }) else {
        return;
    };
    // SAFETY: only the member identified by the event type is accessed, and it can be null.
    let (filter, allowed) = unsafe {
        match event.r#type {
            FWPM_NET_EVENT_TYPE_CLASSIFY_DROP => (
                event
                    .Anonymous
                    .classifyDrop
                    .as_ref()
                    .map(|one| one.filterId),
                false,
            ),
            FWPM_NET_EVENT_TYPE_CLASSIFY_ALLOW => (
                event
                    .Anonymous
                    .classifyAllow
                    .as_ref()
                    .map(|one| one.filterId),
                true,
            ),
            _ => return,
        }
    };
    let (Some(filter), Some(address)) = (filter, remote(&event.header)) else {
        return;
    };
    let (program, package) = if allowed {
        identities(&event.header)
    } else {
        (None, None)
    };
    // SAFETY: the subscription's stable context is a SyncSender shared by callbacks.
    let sender = unsafe { &*context.cast::<SyncSender<ConnectionEvent>>() };
    let _ = sender.try_send(ConnectionEvent {
        filter,
        address,
        allowed,
        program,
        package,
    });
}

fn remote(header: &FWPM_NET_EVENT_HEADER2) -> Option<IpAddr> {
    let required = FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET | FWPM_NET_EVENT_FLAG_IP_VERSION_SET;
    if header.flags & required != required {
        return None;
    }
    // SAFETY: the flags say both address and family are initialized, and the family selects the union member.
    unsafe {
        match header.ipVersion {
            FWP_IP_VERSION_V4 => Some(IpAddr::from(header.Anonymous2.remoteAddrV4.to_be_bytes())),
            FWP_IP_VERSION_V6 => Some(
                IpAddr::V6(Ipv6Addr::from(header.Anonymous2.remoteAddrV6.byteArray16))
                    .to_canonical(),
            ),
            _ => None,
        }
    }
}

fn identities(header: &FWPM_NET_EVENT_HEADER2) -> (Option<Vec<u8>>, Option<Vec<u32>>) {
    let has_program = header.flags & FWPM_NET_EVENT_FLAG_APP_ID_SET != 0
        && !header.appId.data.is_null()
        && (1..=8192).contains(&header.appId.size);
    let has_package =
        header.flags & FWPM_NET_EVENT_FLAG_PACKAGE_ID_SET != 0 && !header.packageSid.is_null();
    // SAFETY: WFP owns the buffers through the callback. These flags describe their validity.
    unsafe {
        let program = has_program.then(|| {
            std::slice::from_raw_parts(header.appId.data, header.appId.size as usize).to_vec()
        });
        let package = has_package.then(|| {
            let length = GetLengthSid(PSID(header.packageSid.cast()));
            std::slice::from_raw_parts(
                header.packageSid.cast::<u32>(),
                length as usize / size_of::<u32>(),
            )
            .to_vec()
        });
        (program, package)
    }
}
