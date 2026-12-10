//! macOS-specific DNS-server discovery via `SystemConfiguration.framework`.
//!
//! Unlike Linux, macOS doesn't treat `/etc/resolv.conf` as authoritative.
//! The live resolver state is stored in the System Configuration dynamic
//! store and is managed by `configd`. On VPN + split-DNS setups
//! `/etc/resolv.conf` is typically either missing, stale, or points at
//! only one leg of the resolver table — following it there gets us the
//! wrong answer.
//!
//! This module queries `State:/Network/Global/DNS` and returns the
//! primary nameserver list (the set `configd` tells the system resolver
//! to use). That's the fix for the most common macOS failure mode: "I
//! connected to a VPN and DNS stopped working inside the sandbox."
//!
//! What this intentionally does *not* handle: per-domain split-DNS
//! routing (e.g. `*.corp.example.com → 10.0.0.53`, everything else →
//! `8.8.8.8`). That routing lives in the per-service `Setup:/Network/
//! Service/<uuid>/DNS` / `State:/Network/Service/<uuid>/DNS` keys and
//! requires a match engine to implement. Tracked as future work.

use std::ffi::{c_char, c_void};
use std::io::{self, Error, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::ptr;

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType, ToVoid};
use core_foundation::dictionary::CFDictionary;
use core_foundation::propertylist::CFPropertyList;
use core_foundation::string::CFString;
use system_configuration::dynamic_store::{
    SCDynamicStore, SCDynamicStoreBuilder, SCDynamicStoreCallBackContext,
};
use system_configuration::sys::dynamic_store::SCDynamicStoreSetDispatchQueue;
use system_configuration::sys::schema_definitions::kSCPropNetDNSServerAddresses;
use tokio::sync::mpsc;

use super::{nameserver_addr, split_zone};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const GLOBAL_DNS: &str = "State:/Network/Global/DNS";

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(in crate::engine::dns) struct HostDnsWatch {
    store: SCDynamicStore,
    changes: mpsc::Receiver<()>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl HostDnsWatch {
    pub(in crate::engine::dns) fn new() -> io::Result<Self> {
        let (notify_change, changes) = mpsc::channel(1);
        let store = SCDynamicStoreBuilder::new("microsandbox-dns-watch")
            .callback_context(SCDynamicStoreCallBackContext {
                callout: |_, _, sender: &mut mpsc::Sender<()>| {
                    let _ = sender.try_send(());
                },
                info: notify_change,
            })
            .build()
            .ok_or_else(|| Error::other("create DNS watch dynamic store"))?;
        let keys = CFArray::from_CFTypes(&[
            CFString::from_static_string(GLOBAL_DNS),
            CFString::from_static_string("State:/Network/Global/IPv4"),
            CFString::from_static_string("State:/Network/Global/IPv6"),
        ]);
        let patterns = CFArray::<CFString>::from_CFTypes(&[]);
        if !store.set_notification_keys(&keys, &patterns) {
            return Err(Error::other("subscribe to dynamic store DNS changes"));
        }

        // SAFETY: The label is NUL-terminated and a null attribute selects a serial queue.
        let queue =
            unsafe { dispatch_queue_create(c"microsandbox-dns-watch".as_ptr(), ptr::null()) };
        if queue.is_null() {
            return Err(Error::other("create DNS watch dispatch queue"));
        }

        // SAFETY: The store and queue are live. SystemConfiguration retains a successfully
        // registered queue, so release our create reference regardless of the result.
        let registered = unsafe {
            let registered = SCDynamicStoreSetDispatchQueue(store.as_concrete_TypeRef(), queue);
            dispatch_release(queue);
            registered
        };
        if registered == 0 {
            return Err(Error::other("register DNS watch dispatch queue"));
        }

        Ok(Self { store, changes })
    }

    pub(in crate::engine::dns) async fn changed(&mut self) -> io::Result<()> {
        self.changes
            .recv()
            .await
            .ok_or_else(|| Error::new(ErrorKind::BrokenPipe, "DNS watcher closed"))
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

// SAFETY: The store is scheduled on a serial dispatch queue. The callback only uses its own
// channel sender there. The owner may move across Tokio threads and only unschedules the store.
unsafe impl Send for HostDnsWatch {}

impl Drop for HostDnsWatch {
    fn drop(&mut self) {
        // SAFETY: The store is still live. Passing null cancels dispatch-queue delivery.
        unsafe {
            SCDynamicStoreSetDispatchQueue(self.store.as_concrete_TypeRef(), ptr::null_mut())
        };
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

// libdispatch is provided by libSystem on macOS.
unsafe extern "C" {
    fn dispatch_queue_create(label: *const c_char, attr: *const c_void) -> *mut c_void;
    fn dispatch_release(object: *mut c_void);
}

/// Read the primary DNS servers from the macOS dynamic store.
///
/// Returns the list of `SocketAddr`s on port 53 in the order `configd`
/// has configured them. Returns an empty `Vec` (not `Err`) when the
/// `Global/DNS` key exists but carries no `ServerAddresses`. Returns
/// `Err` only when we can't create the store or the key is entirely
/// absent (rare on a running system, but possible in degenerate
/// network-off states).
pub fn read_dns_servers() -> io::Result<Vec<SocketAddr>> {
    let store = SCDynamicStoreBuilder::new("microsandbox-network")
        .build()
        .ok_or_else(|| Error::other("SCDynamicStoreBuilder::build failed"))?;

    let key = CFString::from_static_string(GLOBAL_DNS);
    let dict = match store
        .get(key)
        .and_then(CFPropertyList::downcast_into::<CFDictionary>)
    {
        Some(d) => d,
        None => {
            return Err(Error::new(
                ErrorKind::NotFound,
                "State:/Network/Global/DNS is absent",
            ));
        }
    };

    let addresses = match dict
        .find(unsafe { kSCPropNetDNSServerAddresses }.to_void())
        .map(|ptr| unsafe { CFType::wrap_under_get_rule(*ptr) })
        .and_then(CFType::downcast_into::<CFArray>)
    {
        Some(a) => a,
        None => return Ok(Vec::new()), // key present, no servers listed
    };

    let mut out = Vec::with_capacity(addresses.len() as usize);
    for ptr in &addresses {
        let Some(cfstr) = unsafe { CFType::wrap_under_get_rule(*ptr) }.downcast_into::<CFString>()
        else {
            continue;
        };

        let s = cfstr.to_string();
        // On an IPv6-only network the dynamic store hands back scoped link-local
        // entries such as `fe80::1%en0`. `IpAddr`'s parser rejects the RFC 4007
        // zone, so strip it first and carry it through as an interface scope.
        let (address, zone) = split_zone(&s);
        match address.parse::<IpAddr>() {
            Ok(ip) => {
                if let Some(address) = nameserver_addr(ip, zone) {
                    out.push(address);
                }
            }
            Err(_) => {
                tracing::warn!(
                    address = %s,
                    "skipping SCDynamicStore nameserver entry that isn't a parseable IP"
                );
            }
        }
    }

    Ok(out)
}
