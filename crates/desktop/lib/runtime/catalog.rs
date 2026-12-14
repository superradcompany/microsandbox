//! Read runtime catalogs into renderer-independent display models.

use anyhow::Result;
use microsandbox::sandbox::{SandboxFsOps, SandboxStatus};
use microsandbox::{NetworkPolicy, Sandbox, Snapshot};

use super::service::policy;
use super::{Creation, Runtime};
use crate::domain::{Network, Sandbox as Model, Status};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Runtime {
    /// Load every catalog page, retaining all lifecycle states without guessing transitions.
    pub(super) async fn catalog(&self) -> Result<Vec<Model>> {
        let snapshots = Snapshot::list().await?;
        let mut result = vec![];
        let mut cursor = None;
        loop {
            let page = Sandbox::list_with(|mut b| {
                b = b.limit(100);
                if let Some(cursor) = cursor {
                    b = b.cursor(cursor);
                }
                b
            })
            .await?;
            for handle in page.sandboxes {
                let config = match handle.active_config()? {
                    Some(config) => config,
                    None => handle.config()?,
                };
                let spec = config.spec;
                let status = match handle.status_snapshot() {
                    SandboxStatus::Running => Status::Running,
                    SandboxStatus::Paused => Status::Paused,
                    SandboxStatus::Starting => Status::Starting,
                    SandboxStatus::Draining => Status::Stopping,
                    SandboxStatus::Crashed => Status::Crashed,
                    SandboxStatus::Created | SandboxStatus::Stopped => Status::Stopped,
                };
                let domains = spec
                    .labels
                    .get("desktop.domains")
                    .map(|s| {
                        s.split(',')
                            .filter(|s| !s.is_empty())
                            .map(str::to_owned)
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                let actual = match &spec.network.policy {
                    Some(policy) => serde_json::to_value(policy)?,
                    None => serde_json::to_value(NetworkPolicy::default())?,
                };
                let network = if !spec.network.enabled {
                    Network::None
                } else {
                    [Network::Public, Network::Selected, Network::None]
                        .into_iter()
                        .find(|network| {
                            let draft = Creation {
                                name: String::new(),
                                image: String::new(),
                                cpus: 1,
                                memory: 1,
                                network: *network,
                                domains: domains.clone(),
                            };
                            policy(&draft)
                                .ok()
                                .and_then(|p| serde_json::to_value(p).ok())
                                .is_some_and(|p| p == actual)
                        })
                        .unwrap_or(Network::Custom)
                };
                result.push(Model {
                    name: handle.name().into(),
                    image: match &spec.image {
                        microsandbox::sandbox::RootfsSource::Oci(source) => {
                            source.reference.clone()
                        }
                        _ => "Local root filesystem".into(),
                    },
                    status,
                    cpus: spec.resources.cpus.into(),
                    memory: spec.resources.memory_mib,
                    network,
                    domains,
                    shared: !spec.mounts.is_empty(),
                    secret: spec
                        .network
                        .secrets
                        .as_ref()
                        .is_some_and(|config| !config.secrets.is_empty()),
                    ports: spec
                        .network
                        .ports
                        .iter()
                        .map(|p| {
                            format!(
                                "{}:{} → sandbox:{} ({:?})",
                                p.host_bind, p.host_port, p.guest_port, p.protocol
                            )
                        })
                        .collect(),
                    files: vec![],
                    checkpoints: snapshots
                        .iter()
                        .filter(|s| s.group() == Some(handle.name()))
                        .map(|s| crate::domain::Checkpoint {
                            reference: s.digest().to_owned(),
                            name: s.name().unwrap_or(s.digest()).to_owned(),
                            time: s.created_at().to_string(),
                            files: vec![],
                        })
                        .collect(),
                    output: vec![],
                    events: vec![],
                });
            }
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        Ok(result)
    }

    /// List workspace entries without eagerly reading arbitrary file contents.
    pub(super) async fn files(&self, name: &str) -> Result<Vec<(String, String)>> {
        let fs = SandboxFsOps::with_backend(self.backend.clone(), name);
        let mut files = fs
            .list("/workspace")
            .await?
            .into_iter()
            .filter(|entry| {
                matches!(
                    entry.kind,
                    microsandbox::sandbox::fs::FsEntryKind::File
                        | microsandbox::sandbox::fs::FsEntryKind::Directory
                )
            })
            .map(|entry| {
                let name = entry
                    .path
                    .rsplit('/')
                    .next()
                    .unwrap_or(&entry.path)
                    .to_owned();
                let name = if matches!(
                    entry.kind,
                    microsandbox::sandbox::fs::FsEntryKind::Directory
                ) {
                    format!("{name}/")
                } else {
                    name
                };
                (name, String::new())
            })
            .collect::<Vec<_>>();
        files.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(files)
    }
}
