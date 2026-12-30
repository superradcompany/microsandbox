//! macOS default-route router discovery from the SystemConfiguration dynamic store.

use std::net::IpAddr;

use core_foundation::base::{CFType, TCFType};
use core_foundation::dictionary::CFDictionary;
use core_foundation::propertylist::CFPropertyList;
use core_foundation::string::CFString;
use system_configuration::dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder};

use super::NextHopProbe;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const IPV4_GLOBAL_ROUTE: &str = "State:/Network/Global/IPv4";
const IPV6_GLOBAL_ROUTE: &str = "State:/Network/Global/IPv6";
const ROUTER_PROPERTY: &str = "Router";

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Read the host's selected default router for `target`'s address family.
#[cfg_attr(test, allow(dead_code))]
pub(super) fn default_route_next_hop(
    target: IpAddr,
    _interface_names: &[String],
    _interface_index: Option<u32>,
) -> NextHopProbe {
    let store_key = match target {
        IpAddr::V4(_) => IPV4_GLOBAL_ROUTE,
        IpAddr::V6(_) => IPV6_GLOBAL_ROUTE,
    };
    let Some(store) = SCDynamicStoreBuilder::new("microsandbox-route-probe").build() else {
        return NextHopProbe::Unavailable;
    };
    NextHopProbe::Known(read_router(&store, store_key))
}

#[cfg_attr(test, allow(dead_code))]
fn read_router(store: &SCDynamicStore, store_key: &'static str) -> Option<IpAddr> {
    let key = CFString::from_static_string(store_key);
    let dict = store
        .get(key)
        .and_then(CFPropertyList::downcast_into::<CFDictionary>)?;

    let router_key = CFString::from_static_string(ROUTER_PROPERTY);
    let router = dict
        .find(router_key.as_CFTypeRef())
        .map(|value| unsafe { CFType::wrap_under_get_rule(*value) })?
        .downcast_into::<CFString>()?
        .to_string();

    // Scoped IPv6 routers may carry an RFC 4007 `%zone` suffix that `IpAddr` rejects.
    let address = router
        .split_once('%')
        .map_or(router.as_str(), |(address, _)| address);
    address
        .parse::<IpAddr>()
        .ok()
        .filter(|address| !address.is_unspecified())
}
