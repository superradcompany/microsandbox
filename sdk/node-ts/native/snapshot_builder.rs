use microsandbox::snapshot::{Checkpoint as RustSnapshot, SnapshotBuilder as RustSnapshotBuilder};
use napi::bindgen_prelude::*;
use napi_derive::napi;

use crate::error::to_napi_error;
use crate::snapshot::{JsSnapshot, JsSnapshotArchive};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Built snapshot configuration produced by `SnapshotBuilder.build()`.
#[derive(Clone)]
#[napi(object, js_name = "SnapshotConfig")]
pub struct JsSnapshotConfig {
    pub guest_flush: String,
    pub name: String,
    pub group: Option<String>,
    pub source_sandbox: Option<String>,
    pub dest_dir: Option<String>,
    // Keep the public name stable when napi-rs renders this renamed nested object.
    #[napi(ts_type = "Array<SnapshotLabel>")]
    pub labels: Vec<JsSnapshotLabel>,
    pub force: bool,
    pub record_integrity: bool,
    pub full: bool,
}

#[derive(Clone)]
#[napi(object, js_name = "SnapshotLabel")]
pub struct JsSnapshotLabel {
    pub key: String,
    pub value: String,
}

/// Fluent builder for a snapshot. Returned by `Snapshot.builder(name)`.
/// The source sandbox is set with `fromSandbox()` and is required.
#[napi(js_name = "SnapshotBuilder")]
pub struct JsSnapshotBuilder {
    guest_flush: String,
    inner: Option<RustSnapshotBuilder>,
    local: bool,
    name: String,
    group: Option<String>,
    source_sandbox: Option<String>,
    dest_dir: Option<String>,
    labels: Vec<(String, String)>,
    force: bool,
    record_integrity: bool,
    full: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

#[napi]
impl JsSnapshotBuilder {
    #[napi(constructor)]
    pub fn new(name: String) -> Self {
        let builder = RustSnapshot::builder(&name);
        let local = microsandbox::context::configured_provider_kind()
            .map(|kind| kind == microsandbox::context::ContextKind::Local)
            .unwrap_or(false);
        Self::from_builder(name, builder, local)
    }

    /// Create the artifact under this parent directory instead of the
    /// default snapshots store. The snapshot group is created under this root.
    #[napi(js_name = "destDir")]
    pub fn dest_dir(&mut self, dest_dir: String) -> Result<&Self> {
        let dest_dir = if self.local {
            crate::path::anchor_local_host_path_string(&dest_dir)?
        } else {
            dest_dir
        };
        let prev = self.take_inner();
        self.inner = Some(prev.dest_dir(&dest_dir));
        self.dest_dir = Some(dest_dir);
        Ok(self)
    }

    /// Install the snapshot in this group (defaults to the source sandbox's name).
    #[napi]
    pub fn group(&mut self, group: String) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.group(&group));
        self.group = Some(group);
        self
    }

    /// Set the source sandbox to snapshot. Required.
    // `from_*` normally takes no self, but napi setters mutate in place and
    // the JS-facing name `fromSandbox` is the contract.
    #[allow(clippy::wrong_self_convention)]
    #[napi(js_name = "fromSandbox")]
    pub fn from_sandbox(&mut self, source_sandbox: String) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.from_sandbox(source_sandbox.clone()));
        self.source_sandbox = Some(source_sandbox);
        self
    }

    /// Attach a key-value label. May be called multiple times.
    #[napi]
    pub fn label(&mut self, key: String, value: String) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.label(key.clone(), value.clone()));
        self.labels.push((key, value));
        self
    }

    /// Overwrite an archive destination; installed group members are immutable.
    #[napi]
    pub fn force(&mut self) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.force());
        self.force = true;
        self
    }

    /// Compute and record content integrity at create time.
    #[napi(js_name = "recordIntegrity")]
    pub fn record_integrity(&mut self) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.record_integrity());
        self.record_integrity = true;
        self
    }

    /// Capture disk, memory, execution, and device state from a running sandbox.
    #[napi]
    pub fn full(&mut self) -> &Self {
        let prev = self.take_inner();
        self.inner = Some(prev.full());
        self.full = true;
        self
    }

    /// Select optional writeback: auto, required, or skip. Required storage barriers remain.
    #[napi]
    pub fn guest_flush(&mut self, policy: String) -> Result<&Self> {
        let parsed = guest_flush_policy(Some(policy.clone()))?;
        let prev = self.take_inner();
        self.inner = Some(prev.guest_flush(parsed));
        self.guest_flush = policy;
        Ok(self)
    }

    /// Snapshot the accumulated configuration.
    #[napi]
    pub fn build(&self) -> JsSnapshotConfig {
        JsSnapshotConfig {
            guest_flush: self.guest_flush.clone(),
            name: self.name.clone(),
            group: self.group.clone(),
            source_sandbox: self.source_sandbox.clone(),
            dest_dir: self.dest_dir.clone(),
            labels: self
                .labels
                .iter()
                .map(|(k, v)| JsSnapshotLabel {
                    key: k.clone(),
                    value: v.clone(),
                })
                .collect(),
            force: self.force,
            record_integrity: self.record_integrity,
            full: self.full,
        }
    }

    /// Create the snapshot.
    ///
    /// # Safety
    /// `&mut self` async requires the napi-rs `unsafe` tag. We drain
    /// the inner builder synchronously before awaiting, so it's
    /// effectively safe. JS callers see a normal
    /// `create(): Promise<Snapshot>`.
    #[napi]
    pub async unsafe fn create(&mut self) -> Result<JsSnapshot> {
        let b = self
            .inner
            .take()
            .ok_or_else(|| napi::Error::from_reason("SnapshotBuilder already consumed"))?;
        let snap = b.create().await.map_err(to_napi_error)?;
        Ok(JsSnapshot::from_rust(snap))
    }

    /// Capture directly to an archive without installing a snapshot artifact.
    #[napi(js_name = "createArchive")]
    pub fn create_archive<'env>(
        &mut self,
        env: &'env Env,
        out: String,
        plain_tar: Option<bool>,
    ) -> Result<PromiseRaw<'env, JsSnapshotArchive>> {
        let out = crate::path::anchor_local_host_path(&out);
        let builder = self
            .inner
            .take()
            .ok_or_else(|| napi::Error::from_reason("SnapshotBuilder already consumed"))?;
        env.spawn_future(async move {
            let out = out?;
            let archive = builder
                .create_archive(&out, plain_tar.unwrap_or(false))
                .await
                .map_err(to_napi_error)?;
            Ok(JsSnapshotArchive::from_rust(archive))
        })
    }
}

impl JsSnapshotBuilder {
    fn take_inner(&mut self) -> RustSnapshotBuilder {
        self.inner
            .take()
            .expect("SnapshotBuilder used after consumption")
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(crate) fn guest_flush_policy(
    value: Option<String>,
) -> Result<microsandbox::snapshot::GuestFlush> {
    value
        .as_deref()
        .unwrap_or("auto")
        .parse()
        .map_err(napi::Error::from_reason)
}

impl JsSnapshotBuilder {
    pub(crate) fn from_builder(
        name: String,
        builder: microsandbox::SnapshotBuilder,
        local: bool,
    ) -> Self {
        Self {
            guest_flush: "auto".into(),
            inner: Some(builder),
            local,
            name,
            group: None,
            source_sandbox: None,
            dest_dir: None,
            labels: Vec::new(),
            force: false,
            record_integrity: false,
            full: false,
        }
    }
}
