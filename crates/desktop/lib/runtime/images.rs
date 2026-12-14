//! Image downloads with the shared Rust registry's progress events and SDK catalog persistence.

use anyhow::{Context, Result, ensure};
use microsandbox::{Image, config::RegistryOptions, sandbox::RootDisk};
use microsandbox_image::{GlobalCache, Platform, PullOptions, Registry, RootfsMaterialization};

use super::Runtime;
use super::progress::{JobGuard, OperationProgress, ProgressSender};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Runtime {
    /// Pull with the desktop backend's registry credentials, TLS settings, cache, and disk defaults.
    pub(super) async fn pull_image(
        &self,
        reference: &str,
        progress: Option<&ProgressSender>,
    ) -> Result<()> {
        tokio::time::timeout(
            std::time::Duration::from_secs(600),
            self.pull_image_inner(reference, progress),
        )
        .await
        .context("Image pull timed out after 10 minutes. Refresh Images before retrying.")?
    }

    /// Retain the pull job and cache scope until the image is published in the catalog.
    async fn pull_image_inner(
        &self,
        reference: &str,
        progress: Option<&ProgressSender>,
    ) -> Result<()> {
        let local = self
            .backend
            .as_local()
            .context("Image pulls require the local backend")?;
        let image_ref = reference.parse().context("Invalid image reference")?;
        let defaults = &local.config().sandbox_defaults.oci;
        ensure!(
            defaults.upper_size_mib.is_none() || defaults.root_disk.is_none(),
            "Conflicting OCI root disk defaults"
        );
        ensure!(
            !matches!(defaults.root_disk, Some(RootDisk::DiskImage { .. })),
            "A shared disk image cannot be an OCI default"
        );
        let options = PullOptions {
            materialization: if matches!(defaults.root_disk, Some(RootDisk::Flat { .. })) {
                RootfsMaterialization::Flat
            } else {
                RootfsMaterialization::Layered
            },
            ..Default::default()
        };
        let cache = GlobalCache::new(&local.cache_dir())?.operation();
        if let Some((_, metadata)) =
            Registry::pull_cached_async(&cache, &image_ref, &options).await?
        {
            Image::persist(local, reference, metadata).await?;
            return Ok(());
        }
        let config = local
            .registry_config(image_ref.registry(), RegistryOptions::default())
            .await?;
        let registry = Registry::builder(Platform::host_linux(), cache)
            .auth(config.auth)
            .extra_ca_certs(config.ca_certs)
            .add_insecure_registries(config.insecure_registries)
            .build()?;
        let (mut events, task) = registry.pull_with_progress(&image_ref, &options);
        let _guard = JobGuard(task.abort_handle());
        let forward = async {
            while let Some(event) = events.recv().await {
                if let Some(progress) = progress {
                    progress.send_replace(OperationProgress::pull(event));
                }
            }
        };
        let (result, ()) = tokio::join!(task, forward);
        result??;
        // Keep the registry's operation scope alive until publication in the desktop catalog.
        let cache = GlobalCache::new(&local.cache_dir())?.operation();
        let metadata = cache
            .read_image_metadata_async(&image_ref)
            .await?
            .context("Downloaded image metadata is missing")?;
        Image::persist(local, reference, metadata).await?;
        Ok(())
    }
}
