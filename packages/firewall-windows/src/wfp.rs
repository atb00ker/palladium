//! Palladium Firewall's part of the Windows Filtering Platform: one provider, one sublayer and the filters in
//! it. Nothing here reads or changes another program's filters.

use std::collections::HashSet;
use std::io;
use std::net::IpAddr;
use std::ptr::null_mut;

use windows::Win32::Foundation::{
    FWP_E_ALREADY_EXISTS, FWP_E_FILTER_NOT_FOUND, FWP_E_PROVIDER_NOT_FOUND,
    FWP_E_SUBLAYER_NOT_FOUND, HANDLE, HLOCAL, LocalFree,
};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FWP_ACTION_BLOCK, FWP_ACTION_PERMIT, FWP_BYTE_BLOB, FWP_BYTE_BLOB_TYPE,
    FWP_CONDITION_FLAG_IS_LOOPBACK, FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0,
    FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED, FWP_FILTER_ENUM_OVERLAPPING, FWP_MATCH_EQUAL,
    FWP_MATCH_FLAGS_ALL_SET, FWP_SECURITY_DESCRIPTOR_TYPE, FWP_SID, FWP_UINT8, FWP_UINT16,
    FWP_UINT32, FWP_V4_ADDR_AND_MASK, FWP_V4_ADDR_MASK, FWP_V6_ADDR_AND_MASK, FWP_V6_ADDR_MASK,
    FWP_VALUE0, FWP_VALUE0_0, FWPM_ACTION0, FWPM_CONDITION_ALE_APP_ID,
    FWPM_CONDITION_ALE_PACKAGE_ID, FWPM_CONDITION_ALE_USER_ID, FWPM_CONDITION_FLAGS,
    FWPM_CONDITION_IP_LOCAL_PORT, FWPM_CONDITION_IP_PROTOCOL, FWPM_CONDITION_IP_REMOTE_ADDRESS,
    FWPM_CONDITION_IP_REMOTE_PORT, FWPM_DISPLAY_DATA0, FWPM_FILTER_CONDITION0,
    FWPM_FILTER_ENUM_TEMPLATE0, FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT, FWPM_FILTER_FLAG_DISABLED,
    FWPM_FILTER_FLAG_PERSISTENT, FWPM_FILTER_FLAGS, FWPM_FILTER0, FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_PROVIDER_FLAG_PERSISTENT, FWPM_PROVIDER0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SESSION0, FWPM_SUBLAYER_FLAG_PERSISTENT, FWPM_SUBLAYER0,
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterCreateEnumHandle0,
    FwpmFilterDeleteById0, FwpmFilterDestroyEnumHandle0, FwpmFilterEnum0, FwpmFilterGetById0,
    FwpmFreeMemory0, FwpmProviderAdd0, FwpmProviderDeleteByKey0, FwpmSubLayerAdd0,
    FwpmSubLayerDeleteByKey0, FwpmSubLayerGetByKey0, FwpmTransactionAbort0, FwpmTransactionBegin0,
    FwpmTransactionCommit0,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::PSECURITY_DESCRIPTOR;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
use windows::core::{GUID, HRESULT, HSTRING, PCWSTR, PWSTR};

use crate::filters::{Action, Condition, Direction, Filter, Identity};

const PROVIDER: GUID = GUID::from_u128(0x867beda0_1f11_4298_8ce7_019ede1445ae);
const SUBLAYER: GUID = GUID::from_u128(0x942dfa36_e82e_4d20_a119_d1bdce79ba32);
const LAYERS: [GUID; 4] = [
    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
];
/// The accounts of Windows' own services. `CC` is the right a filter asks for.
const SERVICE_ACCOUNTS: &str = "O:SYG:SYD:(A;;CC;;;SY)(A;;CC;;;LS)(A;;CC;;;NS)";

/// How long filters stay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lifetime {
    /// Until something removes them, also over a restart of Windows.
    Persistent,
    /// Until this engine closes, also when the program crashes.
    Session,
}

/// A connection to the filtering platform.
pub(crate) struct Engine {
    pub(crate) handle: HANDLE,
    lifetime: Lifetime,
}

pub(crate) fn check(code: u32) -> io::Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(code.cast_signed()))
    }
}

/// `check`, but these results are fine too.
fn check_or(code: u32, fine: &[HRESULT]) -> io::Result<()> {
    if fine.iter().any(|one| one.0 == code.cast_signed()) {
        Ok(())
    } else {
        check(code)
    }
}

fn display(name: &mut [u16]) -> FWPM_DISPLAY_DATA0 {
    FWPM_DISPLAY_DATA0 {
        name: PWSTR(name.as_mut_ptr()),
        description: PWSTR::null(),
    }
}

fn zero_ended(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

impl Engine {
    pub(crate) fn open(lifetime: Lifetime) -> io::Result<Self> {
        let mut name = zero_ended("Palladium Firewall");
        let session = FWPM_SESSION0 {
            displayData: display(&mut name),
            flags: match lifetime {
                Lifetime::Persistent => 0,
                Lifetime::Session => FWPM_SESSION_FLAG_DYNAMIC,
            },
            ..Default::default()
        };
        let mut handle = HANDLE::default();
        // SAFETY: the session and its name outlive the call and the out pointer is valid.
        check(unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut handle,
            )
        })?;
        Ok(Self { handle, lifetime })
    }

    pub(crate) fn transaction<T>(
        &mut self,
        work: impl FnOnce(&Self) -> io::Result<T>,
    ) -> io::Result<T> {
        // SAFETY: this engine owns the open handle, exclusively borrowed for the transaction.
        check(unsafe { FwpmTransactionBegin0(self.handle, 0) })?;
        let mut transaction = Transaction {
            engine: self,
            committed: false,
        };
        let value = work(transaction.engine)?;
        // SAFETY: the owner started a transaction above, and the handle is still open.
        check(unsafe { FwpmTransactionCommit0(transaction.engine.handle) })?;
        transaction.committed = true;
        Ok(value)
    }

    /// Adds Palladium Firewall's provider and sublayer unless they are there.
    pub(crate) fn prepare(&self) -> io::Result<()> {
        let mut name = zero_ended("Palladium Firewall");
        let provider = FWPM_PROVIDER0 {
            providerKey: PROVIDER,
            displayData: display(&mut name),
            flags: FWPM_PROVIDER_FLAG_PERSISTENT,
            ..Default::default()
        };
        let mut key = PROVIDER;
        let sublayer = FWPM_SUBLAYER0 {
            subLayerKey: SUBLAYER,
            displayData: display(&mut name),
            flags: FWPM_SUBLAYER_FLAG_PERSISTENT,
            providerKey: &mut key,
            weight: 0x8000,
            ..Default::default()
        };
        // SAFETY: both objects and what they point to outlive the calls.
        unsafe {
            check_or(
                FwpmProviderAdd0(self.handle, &provider, None),
                &[FWP_E_ALREADY_EXISTS],
            )?;
            check_or(
                FwpmSubLayerAdd0(self.handle, &sublayer, None),
                &[FWP_E_ALREADY_EXISTS],
            )
        }
    }

    /// Whether the platform holds Palladium Firewall's sublayer.
    pub(crate) fn prepared(&self) -> bool {
        let mut sublayer = null_mut();
        // SAFETY: the out pointer is valid; what it receives is freed at once.
        unsafe {
            let found = FwpmSubLayerGetByKey0(self.handle, &SUBLAYER, &mut sublayer) == 0;
            if found {
                FwpmFreeMemory0((&raw mut sublayer).cast());
            }
            found
        }
    }

    /// Whether the platform holds the filter with this number.
    pub(crate) fn holds(&self, id: u64) -> bool {
        let mut filter = null_mut();
        // SAFETY: the out pointer is valid; what it receives is freed at once.
        unsafe {
            let found = FwpmFilterGetById0(self.handle, id, &mut filter) == 0;
            if found {
                let enabled = (*filter).subLayerKey == SUBLAYER
                    && !(*filter).flags.contains(FWPM_FILTER_FLAG_DISABLED);
                FwpmFreeMemory0((&raw mut filter).cast());
                return enabled;
            }
            false
        }
    }

    /// Adds a filter and returns its number.
    pub(crate) fn add(&self, filter: &Filter) -> io::Result<u64> {
        let mut values = Values::default();
        let mut conditions: Vec<FWPM_FILTER_CONDITION0> = filter
            .conditions
            .iter()
            .map(|condition| values.condition(condition))
            .collect::<io::Result<_>>()?;
        let mut name = zero_ended(filter.name);
        let mut provider = PROVIDER;
        let persistent = self.lifetime == Lifetime::Persistent;
        let mut flags = FWPM_FILTER_FLAGS(0);
        if persistent {
            flags |= FWPM_FILTER_FLAG_PERSISTENT;
        }
        if filter.action == Action::Block {
            // No other program's filter can turn a block into a permit.
            flags |= FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT;
        }
        let layer = match (filter.direction, filter.ipv4) {
            (Direction::Outbound, true) => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
            (Direction::Outbound, false) => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
            (Direction::Inbound, true) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
            (Direction::Inbound, false) => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
        };
        let raw = FWPM_FILTER0 {
            displayData: display(&mut name),
            flags,
            // Persistent and dynamic filters belong to separate lookup and removal paths.
            providerKey: if persistent {
                &mut provider
            } else {
                null_mut()
            },
            layerKey: layer,
            subLayerKey: SUBLAYER,
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 {
                    uint8: filter.weight,
                },
            },
            numFilterConditions: conditions.len() as u32,
            filterCondition: conditions.as_mut_ptr(),
            action: FWPM_ACTION0 {
                r#type: match filter.action {
                    Action::Permit => FWP_ACTION_PERMIT,
                    Action::Block => FWP_ACTION_BLOCK,
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let mut id = 0;
        // SAFETY: the filter, its conditions and the values they point to outlive the call.
        check(unsafe { FwpmFilterAdd0(self.handle, &raw, None, Some(&mut id)) })?;
        Ok(id)
    }

    pub(crate) fn delete(&self, id: u64) -> io::Result<()> {
        // SAFETY: the handle is open.
        let code = unsafe { FwpmFilterDeleteById0(self.handle, id) };
        check_or(code, &[FWP_E_FILTER_NOT_FOUND])
    }

    /// Removes every persistent filter of Palladium Firewall.
    pub(crate) fn clear(&self) -> io::Result<()> {
        self.owned_filters()?
            .into_iter()
            .try_for_each(|id| self.delete(id))
    }

    pub(crate) fn owned_filters(&self) -> io::Result<HashSet<u64>> {
        let mut ids = HashSet::new();
        for layer in LAYERS {
            self.list(layer, &mut ids)?;
        }
        Ok(ids)
    }

    fn list(&self, layer: GUID, ids: &mut HashSet<u64>) -> io::Result<()> {
        let mut provider = PROVIDER;
        let template = FWPM_FILTER_ENUM_TEMPLATE0 {
            providerKey: &mut provider,
            layerKey: layer,
            enumType: FWP_FILTER_ENUM_OVERLAPPING,
            flags: FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED,
            actionMask: u32::MAX,
            ..Default::default()
        };
        let mut list = HANDLE::default();
        // SAFETY: the template and its provider outlive the call and the out pointer is valid.
        check(unsafe { FwpmFilterCreateEnumHandle0(self.handle, Some(&template), &mut list) })?;
        let result = loop {
            let mut entries = null_mut();
            let mut count = 0;
            // SAFETY: the list is open and the out pointers are valid.
            let code = unsafe { FwpmFilterEnum0(self.handle, list, 256, &mut entries, &mut count) };
            if code != 0 || count == 0 {
                if !entries.is_null() {
                    // SAFETY: the allocation belongs to this enumeration.
                    unsafe { FwpmFreeMemory0((&raw mut entries).cast()) };
                }
                break check(code);
            }
            // SAFETY: the platform returned `count` pointers to filters, which live until freed.
            unsafe {
                for entry in std::slice::from_raw_parts(entries, count as usize) {
                    let filter = &**entry;
                    if filter.subLayerKey == SUBLAYER {
                        ids.insert(filter.filterId);
                    }
                }
                FwpmFreeMemory0((&raw mut entries).cast());
            }
        };
        // SAFETY: the list is open and not used again.
        unsafe { FwpmFilterDestroyEnumHandle0(self.handle, list) };
        result
    }

    /// Removes everything of Palladium Firewall from the platform.
    pub(crate) fn remove(&mut self) -> io::Result<()> {
        self.transaction(|engine| {
            engine.clear()?;
            // SAFETY: the handle is open and the keys are constants.
            unsafe {
                check_or(
                    FwpmSubLayerDeleteByKey0(engine.handle, &SUBLAYER),
                    &[FWP_E_SUBLAYER_NOT_FOUND],
                )?;
                check_or(
                    FwpmProviderDeleteByKey0(engine.handle, &PROVIDER),
                    &[FWP_E_PROVIDER_NOT_FOUND],
                )
            }
        })
    }
}

struct Transaction<'a> {
    engine: &'a Engine,
    committed: bool,
}

impl Drop for Transaction<'_> {
    fn drop(&mut self) {
        if !self.committed {
            // SAFETY: the handle is open. If a failed commit already ended it this is a no-op.
            unsafe { FwpmTransactionAbort0(self.engine.handle) };
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        // SAFETY: the handle is open and not used again.
        unsafe { FwpmEngineClose0(self.handle) };
    }
}

/// Keeps what the conditions of one filter point to. Boxes stay where they are while the list
/// grows.
#[derive(Default)]
struct Values(Vec<Value>);

struct Descriptor {
    pointer: PSECURITY_DESCRIPTOR,
    length: u32,
}

impl Descriptor {
    fn services() -> io::Result<Self> {
        let mut pointer = PSECURITY_DESCRIPTOR::default();
        let mut length = 0;
        // SAFETY: the text is NUL-terminated and the output pointers are writable.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(SERVICE_ACCOUNTS),
                SDDL_REVISION_1,
                &mut pointer,
                Some(&mut length),
            )?;
        }
        Ok(Self { pointer, length })
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: the descriptor was allocated by LocalAlloc and has no other owner.
        unsafe { LocalFree(Some(HLOCAL(self.pointer.0))) };
    }
}

enum Value {
    Program {
        _id: Vec<u8>,
        _blob: Box<FWP_BYTE_BLOB>,
    },
    Accounts {
        _descriptor: Descriptor,
        _blob: Box<FWP_BYTE_BLOB>,
    },
    Ipv4 {
        _range: Box<FWP_V4_ADDR_AND_MASK>,
    },
    Ipv6 {
        _range: Box<FWP_V6_ADDR_AND_MASK>,
    },
}

impl Values {
    fn condition(&mut self, condition: &Condition) -> io::Result<FWPM_FILTER_CONDITION0> {
        let mut matching = FWP_MATCH_EQUAL;
        let (field, kind, value) = match condition {
            Condition::App(Identity::Package(sid)) => {
                // WFP only reads the SID during the call, while the Filter still owns it.
                let value = FWP_CONDITION_VALUE0_0 {
                    sid: sid.as_ptr().cast_mut().cast(),
                };
                (FWPM_CONDITION_ALE_PACKAGE_ID, FWP_SID, value)
            }
            Condition::App(Identity::Program(id)) => {
                let mut id = id.clone();
                let mut blob = Box::new(FWP_BYTE_BLOB {
                    size: id.len() as u32,
                    data: id.as_mut_ptr(),
                });
                let pointer = &raw mut *blob;
                self.0.push(Value::Program {
                    _id: id,
                    _blob: blob,
                });
                let value = FWP_CONDITION_VALUE0_0 { byteBlob: pointer };
                (FWPM_CONDITION_ALE_APP_ID, FWP_BYTE_BLOB_TYPE, value)
            }
            Condition::ServiceAccount => {
                let descriptor = Descriptor::services()?;
                let mut blob = Box::new(FWP_BYTE_BLOB {
                    size: descriptor.length,
                    data: descriptor.pointer.0.cast(),
                });
                let pointer = &raw mut *blob;
                self.0.push(Value::Accounts {
                    _descriptor: descriptor,
                    _blob: blob,
                });
                let value = FWP_CONDITION_VALUE0_0 { sd: pointer };
                let kind = FWP_SECURITY_DESCRIPTOR_TYPE;
                (FWPM_CONDITION_ALE_USER_ID, kind, value)
            }
            Condition::Remote(palladium_firewall::rules::Network {
                address: IpAddr::V4(address),
                prefix,
            }) => {
                let mut range = Box::new(FWP_V4_ADDR_AND_MASK {
                    addr: u32::from(*address),
                    mask: u32::MAX.checked_shl(32 - u32::from(*prefix)).unwrap_or(0),
                });
                let pointer = &raw mut *range;
                self.0.push(Value::Ipv4 { _range: range });
                let value = FWP_CONDITION_VALUE0_0 {
                    v4AddrMask: pointer,
                };
                (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V4_ADDR_MASK, value)
            }
            Condition::Remote(palladium_firewall::rules::Network {
                address: IpAddr::V6(address),
                prefix,
            }) => {
                let mut range = Box::new(FWP_V6_ADDR_AND_MASK {
                    addr: address.octets(),
                    prefixLength: *prefix,
                });
                let pointer = &raw mut *range;
                self.0.push(Value::Ipv6 { _range: range });
                let value = FWP_CONDITION_VALUE0_0 {
                    v6AddrMask: pointer,
                };
                (FWPM_CONDITION_IP_REMOTE_ADDRESS, FWP_V6_ADDR_MASK, value)
            }
            Condition::RemotePort(port) => {
                let value = FWP_CONDITION_VALUE0_0 { uint16: *port };
                (FWPM_CONDITION_IP_REMOTE_PORT, FWP_UINT16, value)
            }
            Condition::Protocol(protocol) => {
                let value = FWP_CONDITION_VALUE0_0 { uint8: *protocol };
                (FWPM_CONDITION_IP_PROTOCOL, FWP_UINT8, value)
            }
            Condition::IcmpType(kind) => {
                // At the ALE layers the local port condition carries the ICMP type.
                let value = FWP_CONDITION_VALUE0_0 { uint16: *kind };
                (FWPM_CONDITION_IP_LOCAL_PORT, FWP_UINT16, value)
            }
            Condition::Loopback => {
                matching = FWP_MATCH_FLAGS_ALL_SET;
                let value = FWP_CONDITION_VALUE0_0 {
                    uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                };
                (FWPM_CONDITION_FLAGS, FWP_UINT32, value)
            }
        };
        Ok(FWPM_FILTER_CONDITION0 {
            fieldKey: field,
            matchType: matching,
            conditionValue: FWP_CONDITION_VALUE0 {
                r#type: kind,
                Anonymous: value,
            },
        })
    }
}
