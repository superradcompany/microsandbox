//! `msb pull` argument definitions.
//!
//! The pull logic lives in [`super::image::run_pull`]; this module only
//! defines the shared [`PullArgs`] struct.

use clap::{Args, ValueEnum};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Download an image from a container registry.
#[derive(Debug, Args)]
pub struct PullArgs {
    /// Image to pull (e.g. python, ubuntu).
    pub reference: String,

    /// Re-download even if the image is already cached.
    #[arg(short, long)]
    pub force: bool,

    /// Suppress progress output.
    #[arg(short, long)]
    pub quiet: bool,

    /// Connect to the registry over plain HTTP instead of HTTPS.
    #[arg(long)]
    pub insecure: bool,

    /// Path to a PEM file containing additional CA root certificates to trust.
    #[arg(long, value_name = "PATH")]
    pub ca_certs: Option<String>,

    /// Override the `User-Agent` header sent on proxy `CONNECT` and registry requests.
    #[arg(long, value_name = "VALUE")]
    pub user_agent: Option<String>,

    /// Rootfs artifacts to prepare in addition to downloaded OCI content.
    ///
    /// When omitted, a configured flat OCI root-disk default selects flat materialization;
    /// otherwise the layered representation is prepared.
    #[arg(long, value_enum)]
    pub materialize: Option<PullMaterialization>,
}

/// Rootfs representation prepared by `msb pull` or `msb load`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
pub enum PullMaterialization {
    /// Prepare the existing stitched layered rootfs.
    #[default]
    Layered,
    /// Prepare reusable EROFS layers and one flat ext4 rootfs, skipping fsmeta/VMDK.
    Flat,
    /// Prepare both layered and flat rootfs artifacts.
    All,
}

impl PullMaterialization {
    pub(super) const fn image_materialization(self) -> microsandbox_image::RootfsMaterialization {
        match self {
            Self::Layered => microsandbox_image::RootfsMaterialization::Layered,
            Self::Flat => microsandbox_image::RootfsMaterialization::Flat,
            Self::All => microsandbox_image::RootfsMaterialization::All,
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;

    #[derive(Parser)]
    struct TestCli {
        #[command(flatten)]
        pull: PullArgs,
    }

    #[test]
    fn materialization_mode_distinguishes_omitted_and_explicit_flat() {
        let default = TestCli::try_parse_from(["test", "alpine"]).unwrap();
        assert_eq!(default.pull.materialize, None);

        let flat = TestCli::try_parse_from(["test", "alpine", "--materialize", "flat"]).unwrap();
        assert_eq!(flat.pull.materialize, Some(PullMaterialization::Flat));
        assert_eq!(
            flat.pull.materialize.unwrap().image_materialization(),
            microsandbox_image::RootfsMaterialization::Flat
        );
    }
}
