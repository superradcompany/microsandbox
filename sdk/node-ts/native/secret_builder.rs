use napi::bindgen_prelude::*;
use napi_derive::napi;

use microsandbox_network::builder::{
    SecretBuilder as RustSecretBuilder, SecretsBuilder as RustSecretsBuilder,
};
use microsandbox_network::secrets::config::{SecretEntry as RustSecretEntry, SecretSource};

use crate::outbound_proxy_builder::{JsSecretSourceInput, secret_source_from_js};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// A secret entry produced by `SecretBuilder.build()`.
#[derive(Clone)]
#[napi(object, js_name = "SecretEntry")]
pub struct JsSecretEntry {
    /// Environment variable name exposed to the sandbox (holds the placeholder).
    pub env_var: String,
    /// Secret value (never enters the sandbox). Empty when `source` is set.
    pub value: String,
    /// Host-side source the value is read from, when set with `source()`.
    pub source: Option<JsSecretSourceInput>,
    /// Placeholder string the sandbox sees instead of the real value.
    pub placeholder: String,
    /// Exact host names allowed to receive this secret.
    pub allowed_hosts: Vec<String>,
    /// Wildcard host patterns (e.g. `*.openai.com`) allowed to receive this secret.
    pub allowed_host_patterns: Vec<String>,
    /// Allow any host. **Dangerous** — secret can be exfiltrated.
    pub allow_any_host: bool,
    /// Hosts allowed to receive the placeholder unchanged.
    pub passthrough_hosts: Vec<String>,
    /// Require verified TLS identity before substituting (default: true).
    pub require_tls_identity: bool,
    /// Per-secret override of the network violation action.
    pub violation_action: Option<String>,
    /// Where the secret may be injected into requests.
    // Keep the public name stable when napi-rs renders this renamed nested object.
    #[napi(ts_type = "SecretSubstitution")]
    pub substitution: JsSecretSubstitution,
}

/// Injection sites for a secret value.
#[derive(Clone)]
#[napi(object, js_name = "SecretSubstitution")]
pub struct JsSecretSubstitution {
    pub headers: bool,
    /// When non-empty, restrict header substitution to these field names.
    pub header_fields: Vec<String>,
    pub query: bool,
    pub body: bool,
}

/// Fluent builder for a single secret entry.
#[napi(js_name = "SecretBuilder")]
pub struct JsSecretBuilder {
    inner: Option<RustSecretBuilder>,
}

/// Fluent builder for sandbox-wide secret defaults.
#[napi(js_name = "SecretsBuilder")]
pub struct JsSecretsBuilder {
    inner: Option<RustSecretsBuilder>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

#[napi]
impl JsSecretBuilder {
    #[napi(constructor)]
    pub fn new() -> Self {
        Self {
            inner: Some(RustSecretBuilder::new()),
        }
    }

    /// Environment variable to expose the placeholder under (required).
    #[napi]
    pub fn env(&mut self, env_var: String) -> Result<&Self> {
        let prev = self.take_inner_builder()?;
        self.inner = Some(prev.env(env_var));
        Ok(self)
    }

    /// Secret value. Exactly one of `value()` or `source()` is required.
    #[napi]
    pub fn value(&mut self, value: String) -> Result<&Self> {
        let prev = self.take_inner_builder()?;
        self.inner = Some(prev.value(value));
        Ok(self)
    }

    /// Read the value from a host-side source instead of passing it to `value()`.
    ///
    /// A local sandbox config records only the reference, and the value is
    /// read from the host when the sandbox starts.
    #[napi]
    pub fn source(&mut self, source: JsSecretSourceInput) -> Result<&Self> {
        let source = secret_source_from_js(source, "secret")?;
        let prev = self.take_inner_builder()?;
        self.inner = Some(prev.source(source));
        Ok(self)
    }

    /// Custom placeholder. Auto-generated as `$MSB_<env>` when unset.
    #[napi]
    pub fn placeholder(&mut self, placeholder: String) -> Result<&Self> {
        let prev = self.take_inner_builder()?;
        self.inner = Some(prev.placeholder(placeholder));
        Ok(self)
    }

    /// Add a host allowed to receive the substituted secret value.
    #[napi]
    pub fn allow(&mut self, host: String) -> Result<&Self> {
        let prev = self.take_inner_builder()?;
        self.inner = Some(prev.allow(host));
        Ok(self)
    }

    /// Allow any host. **Dangerous** — secret can be exfiltrated.
    /// Pass `true` to opt in.
    #[napi(js_name = "allowAnyHostDangerous")]
    pub fn allow_any_host_dangerous(&mut self, i_understand: bool) -> Result<&Self> {
        let prev = self.take_inner_builder()?;
        self.inner = Some(prev.allow_any_host_dangerous(i_understand));
        Ok(self)
    }

    /// Require verified TLS identity before substituting (default: true).
    #[napi(js_name = "requireTlsIdentity")]
    pub fn require_tls_identity(&mut self, enabled: bool) -> Result<&Self> {
        let prev = self.take_inner_builder()?;
        self.inner = Some(prev.require_tls_identity(enabled));
        Ok(self)
    }

    /// Allow a host to receive the unchanged placeholder where substitution does not apply.
    /// Enabled substitution locations still receive the real secret on allowed hosts.
    #[napi(js_name = "allowPlaceholderFor")]
    pub fn allow_placeholder_for(&mut self, host: String) -> Result<&Self> {
        let prev = self.take_inner_builder()?;
        self.inner = Some(prev.allow_placeholder_for(host));
        Ok(self)
    }

    /// @deprecated Use allowPlaceholderFor instead.
    #[napi(js_name = "allowPassthroughFor")]
    pub fn allow_passthrough_for(&mut self, host: String) -> Result<&Self> {
        self.allow_placeholder_for(host)
    }

    /// Configure header substitution (default: true).
    #[napi(js_name = "substituteInHeaders")]
    pub fn substitute_in_headers(&mut self, enabled: bool) -> Result<&Self> {
        let prev = self.take_inner_builder()?;
        self.inner = Some(prev.substitute_in_headers(enabled));
        Ok(self)
    }

    /// Enable header substitution but restrict it to the given header fields.
    ///
    /// An empty list restores the default of substituting in every header.
    /// Prefer restricting to the credential header the API reads: substituting
    /// in every header lets an untrusted guest place the placeholder in a
    /// header the upstream host reflects back, leaking the real secret.
    #[napi(js_name = "substituteInHeaderFields")]
    pub fn substitute_in_header_fields(&mut self, fields: Vec<String>) -> Result<&Self> {
        let prev = self.take_inner_builder()?;
        self.inner = Some(prev.substitute_in_header_fields(fields));
        Ok(self)
    }

    /// Configure URL query parameter substitution (default: false).
    #[napi(js_name = "substituteInQuery")]
    pub fn substitute_in_query(&mut self, enabled: bool) -> Result<&Self> {
        let prev = self.take_inner_builder()?;
        self.inner = Some(prev.substitute_in_query(enabled));
        Ok(self)
    }

    /// Configure request body substitution (default: false).
    #[napi(js_name = "substituteInBody")]
    pub fn substitute_in_body(&mut self, enabled: bool) -> Result<&Self> {
        let prev = self.take_inner_builder()?;
        self.inner = Some(prev.substitute_in_body(enabled));
        Ok(self)
    }

    /// Configure the blocking action for this secret.
    #[napi(js_name = "violationAction")]
    pub fn violation_action(&mut self, action: String) -> Result<&Self> {
        let action = parse_violation_action(&action)?;
        let prev = self.take_inner_builder()?;
        self.inner = Some(prev.violation_action(action));
        Ok(self)
    }

    /// Validate the declaration and materialize a secret entry.
    #[napi]
    pub fn build(&mut self) -> Result<JsSecretEntry> {
        let entry = self.take_built()?;
        Ok(to_js_secret_entry(entry))
    }
}

impl JsSecretBuilder {
    fn take_inner_builder(&mut self) -> Result<RustSecretBuilder> {
        self.inner
            .take()
            .ok_or_else(|| napi::Error::from_reason("SecretBuilder already consumed"))
    }

    /// Internal: extract the built `SecretEntry`. Used by parent builders.
    #[allow(dead_code)]
    pub(crate) fn take_built(&mut self) -> Result<RustSecretEntry> {
        let b = self.inner.take().ok_or_else(|| {
            napi::Error::from_reason("SecretBuilder.build() called more than once")
        })?;
        b.build()
            .map_err(|error| crate::error::to_napi_error(error.into()))
    }
}

#[napi]
impl JsSecretsBuilder {
    /// Allow a host to receive unchanged secret placeholders by default. Repeated calls add hosts.
    #[napi(js_name = "allowPlaceholdersFor")]
    pub fn allow_placeholders_for(&mut self, host: String) -> Result<&Self> {
        let previous = self.take_inner_builder()?;
        self.inner = Some(previous.allow_placeholders_for(host));
        Ok(self)
    }

    /// Set the default action for placeholders that cannot be substituted or passed through.
    #[napi(js_name = "violationAction")]
    pub fn violation_action(&mut self, action: String) -> Result<&Self> {
        let action = parse_violation_action(&action)?;
        let previous = self.take_inner_builder()?;
        self.inner = Some(previous.violation_action(action));
        Ok(self)
    }
}

impl JsSecretsBuilder {
    pub(crate) fn new() -> Self {
        Self {
            inner: Some(RustSecretsBuilder::default()),
        }
    }

    pub(crate) fn take_inner_builder(&mut self) -> Result<RustSecretsBuilder> {
        self.inner
            .take()
            .ok_or_else(|| napi::Error::from_reason("SecretsBuilder already consumed"))
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(crate) fn to_js_secret_entry(entry: RustSecretEntry) -> JsSecretEntry {
    let mut allowed_hosts = Vec::new();
    let mut allowed_host_patterns = Vec::new();
    let mut allow_any_host = false;
    for h in entry.allowed_hosts {
        match h {
            microsandbox_network::secrets::config::HostPattern::Exact(s) => allowed_hosts.push(s),
            microsandbox_network::secrets::config::HostPattern::Wildcard(s) => {
                allowed_host_patterns.push(s)
            }
            microsandbox_network::secrets::config::HostPattern::Any => allow_any_host = true,
        }
    }
    JsSecretEntry {
        env_var: entry.env_var,
        value: entry.value.to_string(),
        source: entry.source.map(to_js_secret_source),
        placeholder: entry.placeholder,
        allowed_hosts,
        allowed_host_patterns,
        allow_any_host,
        passthrough_hosts: entry
            .passthrough_hosts
            .into_iter()
            .map(host_pattern_string)
            .collect(),
        require_tls_identity: entry.require_tls_identity,
        violation_action: entry.violation_action.map(|action| {
            match action {
                microsandbox_network::secrets::config::SecretViolationAction::Block => "block",
                microsandbox_network::secrets::config::SecretViolationAction::BlockAndLog => {
                    "block-and-log"
                }
                microsandbox_network::secrets::config::SecretViolationAction::BlockAndTerminate => {
                    "block-and-terminate"
                }
            }
            .to_string()
        }),
        substitution: JsSecretSubstitution {
            headers: entry.substitution.headers,
            header_fields: entry.substitution.header_fields,
            query: entry.substitution.query,
            body: entry.substitution.body,
        },
    }
}

fn to_js_secret_source(source: SecretSource) -> JsSecretSourceInput {
    let (kind, var, reference) = match source {
        SecretSource::Env { var } => ("env", Some(var), None),
        SecretSource::Store { reference } => ("store", None, Some(reference)),
    };
    JsSecretSourceInput {
        kind: kind.to_string(),
        var,
        reference,
    }
}

fn host_pattern_string(pattern: microsandbox_network::secrets::config::HostPattern) -> String {
    match pattern {
        microsandbox_network::secrets::config::HostPattern::Exact(value)
        | microsandbox_network::secrets::config::HostPattern::Wildcard(value) => value,
        microsandbox_network::secrets::config::HostPattern::Any => "*".to_string(),
    }
}

pub(crate) fn parse_violation_action(
    action: &str,
) -> Result<microsandbox_network::secrets::config::SecretViolationAction> {
    use microsandbox_network::secrets::config::SecretViolationAction;
    match action {
        "block" => Ok(SecretViolationAction::Block),
        "block-and-log" => Ok(SecretViolationAction::BlockAndLog),
        "block-and-terminate" => Ok(SecretViolationAction::BlockAndTerminate),
        other => Err(napi::Error::from_reason(format!(
            "invalid secret violation action: {other}"
        ))),
    }
}
