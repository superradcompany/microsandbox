use std::cell::RefCell;
use std::rc::Rc;

use napi::bindgen_prelude::*;
use napi_derive::napi;

use microsandbox::sandbox::SecretSource;
use microsandbox_network::{
    HttpConnectProxyBuilder as RustHttpConnectProxyBuilder, OutboundProxy,
    OutboundProxyBuilder as RustOutboundProxyBuilder, OutboundProxyConfig,
    Socks4ProxyBuilder as RustSocks4ProxyBuilder, Socks5ProxyBuilder as RustSocks5ProxyBuilder,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Selects the protocol for an outbound proxy.
#[napi(js_name = "OutboundProxyBuilder")]
pub struct JsOutboundProxyBuilder {
    inner: Option<RustOutboundProxyBuilder>,
    selection: SharedOutboundProxySelection,
}

pub(crate) type SharedOutboundProxySelection = Rc<RefCell<Option<OutboundProxySelection>>>;

pub(crate) enum OutboundProxySelection {
    HttpConnect(RustHttpConnectProxyBuilder),
    Socks4(RustSocks4ProxyBuilder),
    Socks5(RustSocks5ProxyBuilder),
}

/// Builds an HTTP CONNECT outbound proxy.
#[napi(js_name = "HttpConnectProxyBuilder")]
pub struct JsHttpConnectProxyBuilder {
    selection: SharedOutboundProxySelection,
}

/// Builds a SOCKS4 outbound proxy.
#[napi(js_name = "Socks4ProxyBuilder")]
pub struct JsSocks4ProxyBuilder {
    selection: SharedOutboundProxySelection,
}

/// Builds a SOCKS5 outbound proxy.
#[napi(js_name = "Socks5ProxyBuilder")]
pub struct JsSocks5ProxyBuilder {
    selection: SharedOutboundProxySelection,
}

/// Host-side source for secret material.
#[napi(object, js_name = "SecretSourceInput")]
pub struct JsSecretSourceInput {
    /// Source kind (`env` or `store`).
    pub kind: String,
    /// Host environment variable name.
    pub var: Option<String>,
    /// Host secret-store reference.
    pub reference: Option<String>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl OutboundProxySelection {
    /// Apply credentials to a proxy protocol that supports them.
    fn credentials(self, username: String, password: SecretSource) -> Option<Self> {
        match self {
            Self::HttpConnect(builder) => {
                Some(Self::HttpConnect(builder.credentials(username, password)))
            }
            Self::Socks5(builder) => Some(Self::Socks5(builder.credentials(username, password))),
            Self::Socks4(_) => None,
        }
    }
}

#[napi]
impl JsOutboundProxyBuilder {
    #[napi(constructor)]
    pub fn new() -> Self {
        Self {
            inner: Some(RustOutboundProxyBuilder::new()),
            selection: Rc::new(RefCell::new(None)),
        }
    }

    pub(crate) fn selection(&self) -> SharedOutboundProxySelection {
        Rc::clone(&self.selection)
    }

    /// Select an HTTP CONNECT proxy at `address`.
    #[napi]
    pub fn http_connect(&mut self, address: String) -> Result<JsHttpConnectProxyBuilder> {
        let builder = self
            .inner
            .take()
            .ok_or_else(|| napi::Error::from_reason("OutboundProxyBuilder already consumed"))?;
        self.selection
            .replace(Some(OutboundProxySelection::HttpConnect(
                builder.http_connect(address),
            )));
        Ok(JsHttpConnectProxyBuilder {
            selection: Rc::clone(&self.selection),
        })
    }

    /// Select a SOCKS4 proxy at `address`.
    #[napi]
    pub fn socks4(&mut self, address: String) -> Result<JsSocks4ProxyBuilder> {
        let builder = self
            .inner
            .take()
            .ok_or_else(|| napi::Error::from_reason("OutboundProxyBuilder already consumed"))?;
        self.selection.replace(Some(OutboundProxySelection::Socks4(
            builder.socks4(address),
        )));
        Ok(JsSocks4ProxyBuilder {
            selection: Rc::clone(&self.selection),
        })
    }

    /// Select a SOCKS5 proxy at `address`.
    #[napi]
    pub fn socks5(&mut self, address: String) -> Result<JsSocks5ProxyBuilder> {
        let builder = self
            .inner
            .take()
            .ok_or_else(|| napi::Error::from_reason("OutboundProxyBuilder already consumed"))?;
        self.selection.replace(Some(OutboundProxySelection::Socks5(
            builder.socks5(address),
        )));
        Ok(JsSocks5ProxyBuilder {
            selection: Rc::clone(&self.selection),
        })
    }
}

#[napi]
impl JsHttpConnectProxyBuilder {
    /// Set username authentication and a host-side password source.
    #[napi]
    pub fn credentials(
        &mut self,
        username: String,
        password: JsSecretSourceInput,
    ) -> Result<&Self> {
        apply_selection_credentials(
            &self.selection,
            "HttpConnectProxyBuilder",
            "HTTP CONNECT",
            username,
            password,
        )?;
        Ok(self)
    }

    /// Set the `User-Agent` header sent on the HTTP CONNECT request.
    #[napi]
    pub fn user_agent(&mut self, user_agent: String) -> Result<&Self> {
        let builder = self
            .selection
            .take()
            .ok_or_else(|| napi::Error::from_reason("HttpConnectProxyBuilder already consumed"))?;
        let OutboundProxySelection::HttpConnect(builder) = builder else {
            return Err(napi::Error::from_reason(
                "HttpConnectProxyBuilder selection was replaced",
            ));
        };
        self.selection
            .replace(Some(OutboundProxySelection::HttpConnect(
                builder.user_agent(user_agent),
            )));
        Ok(self)
    }
}

#[napi]
impl JsSocks4ProxyBuilder {
    /// Set the optional user ID sent during the SOCKS4 handshake.
    #[napi]
    pub fn user_id(&mut self, user_id: String) -> Result<&Self> {
        let builder = self
            .selection
            .take()
            .ok_or_else(|| napi::Error::from_reason("Socks4ProxyBuilder already consumed"))?;
        let OutboundProxySelection::Socks4(builder) = builder else {
            return Err(napi::Error::from_reason(
                "Socks4ProxyBuilder selection was replaced",
            ));
        };
        self.selection.replace(Some(OutboundProxySelection::Socks4(
            builder.user_id(user_id),
        )));
        Ok(self)
    }
}

#[napi]
impl JsSocks5ProxyBuilder {
    /// Set username authentication and a host-side password source.
    #[napi]
    pub fn credentials(
        &mut self,
        username: String,
        password: JsSecretSourceInput,
    ) -> Result<&Self> {
        apply_selection_credentials(
            &self.selection,
            "Socks5ProxyBuilder",
            "SOCKS5",
            username,
            password,
        )?;
        Ok(self)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Apply credentials to the proxy builder currently selected for `protocol`.
///
/// `builder_name` names the JavaScript builder class so the errors keep pointing
/// at the object the caller holds.
fn apply_selection_credentials(
    selection: &SharedOutboundProxySelection,
    builder_name: &str,
    protocol: &str,
    username: String,
    password: JsSecretSourceInput,
) -> Result<()> {
    let password = match (password.kind.as_str(), password.var, password.reference) {
        ("env", Some(var), None) => SecretSource::env(var),
        ("env", _, _) => {
            return Err(napi::Error::from_reason(
                "environment secret source requires only var",
            ));
        }
        ("store", None, Some(reference)) => SecretSource::store(reference),
        ("store", _, _) => {
            return Err(napi::Error::from_reason(
                "store secret source requires only reference",
            ));
        }
        (kind, _, _) => {
            return Err(napi::Error::from_reason(format!(
                "unsupported {protocol} password source {kind:?}; expected env or store"
            )));
        }
    };

    let builder = selection
        .borrow_mut()
        .take()
        .ok_or_else(|| napi::Error::from_reason(format!("{builder_name} already consumed")))?;
    let selected = builder.credentials(username, password).ok_or_else(|| {
        napi::Error::from_reason(format!("{builder_name} selection was replaced"))
    })?;
    *selection.borrow_mut() = Some(selected);

    Ok(())
}

pub(crate) fn take_selected_proxy(
    selection: &SharedOutboundProxySelection,
) -> Result<OutboundProxy> {
    let selection = selection.borrow_mut().take().ok_or_else(|| {
        napi::Error::from_reason(
            "proxy callback must select an HTTP CONNECT, SOCKS4, or SOCKS5 proxy builder",
        )
    })?;
    match selection {
        OutboundProxySelection::HttpConnect(builder) => builder.build(),
        OutboundProxySelection::Socks4(builder) => builder.build(),
        OutboundProxySelection::Socks5(builder) => builder.build(),
    }
    .map_err(|error| napi::Error::from_reason(error.to_string()))
}
