//! Pull-through registry mirrors.

use oci_client::Reference;

use microsandbox_types::RegistryAuth;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// A pull-through mirror that is tried before the registry named by an image reference.
///
/// A mirror only serves references whose registry equals `upstream`, so a mirror of one
/// registry can never answer for a same-named repository on another registry.
#[derive(Debug, Clone)]
pub struct RegistryMirror {
    /// Registry host this mirror stands in for, as returned by [`Reference::registry`].
    pub upstream: String,

    /// Mirror host, with an optional port.
    pub registry: String,

    /// Repository path prepended to the original repository. Empty for a host-level mirror.
    pub repository_prefix: String,

    /// Credentials for the mirror host.
    pub auth: RegistryAuth,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RegistryMirror {
    /// Whether this mirror stands in for the registry named by `reference`.
    pub(super) fn serves(&self, reference: &Reference) -> bool {
        self.upstream == reference.registry()
    }

    /// Credentials in the form the registry client expects.
    pub(super) fn client_auth(&self) -> oci_client::secrets::RegistryAuth {
        match &self.auth {
            RegistryAuth::Anonymous => oci_client::secrets::RegistryAuth::Anonymous,
            RegistryAuth::Basic { username, password } => {
                oci_client::secrets::RegistryAuth::Basic(username.clone(), password.clone())
            }
        }
    }

    /// Point `reference` at this mirror, keeping its repository, tag, and digest.
    pub(super) fn rewrite(&self, reference: &Reference) -> Reference {
        let registry = self.registry.clone();
        let prefix = self.repository_prefix.trim_matches('/');
        let repository = if prefix.is_empty() {
            reference.repository().to_owned()
        } else {
            format!("{prefix}/{}", reference.repository())
        };

        match (reference.tag(), reference.digest()) {
            (Some(tag), Some(digest)) => Reference::with_tag_and_digest(
                registry,
                repository,
                tag.to_owned(),
                digest.to_owned(),
            ),
            (None, Some(digest)) => Reference::with_digest(registry, repository, digest.to_owned()),
            (Some(tag), None) => Reference::with_tag(registry, repository, tag.to_owned()),
            (None, None) => Reference::with_tag(registry, repository, "latest".to_owned()),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    fn mirror(upstream: &str, registry: &str, repository_prefix: &str) -> RegistryMirror {
        RegistryMirror {
            upstream: upstream.into(),
            registry: registry.into(),
            repository_prefix: repository_prefix.into(),
            auth: RegistryAuth::Anonymous,
        }
    }

    #[test]
    fn rewrite_prepends_the_proxy_project_to_docker_hub_names() {
        let reference: Reference = "alpine".parse().unwrap();

        let rewritten =
            mirror("docker.io", "harbor.example.com", "dockerhub-proxy").rewrite(&reference);

        assert_eq!(
            rewritten.whole(),
            "harbor.example.com/dockerhub-proxy/library/alpine:latest"
        );
        assert_eq!(rewritten.resolve_registry(), "harbor.example.com");
    }

    #[test]
    fn rewrite_without_a_prefix_only_swaps_the_host() {
        let reference: Reference = "ghcr.io/org/app:1.2".parse().unwrap();

        let rewritten = mirror("ghcr.io", "localhost:5050", "").rewrite(&reference);

        assert_eq!(rewritten.whole(), "localhost:5050/org/app:1.2");
    }

    #[test]
    fn rewrite_keeps_digest_pins() {
        let pinned: Reference = format!("docker.io/library/alpine@{DIGEST}")
            .parse()
            .unwrap();
        let tagged_and_pinned: Reference = format!("docker.io/library/alpine:3.20@{DIGEST}")
            .parse()
            .unwrap();
        let mirror = mirror("docker.io", "mirror.example", "/hub/");

        let pinned = mirror.rewrite(&pinned);
        let tagged_and_pinned = mirror.rewrite(&tagged_and_pinned);

        assert_eq!(
            pinned.whole(),
            format!("mirror.example/hub/library/alpine@{DIGEST}")
        );
        assert_eq!(
            tagged_and_pinned.whole(),
            format!("mirror.example/hub/library/alpine:3.20@{DIGEST}")
        );
    }

    #[test]
    fn serves_only_its_upstream_registry() {
        let mirror = mirror("docker.io", "mirror.example", "");
        let docker_hub: Reference = "alpine".parse().unwrap();
        let other: Reference = "ghcr.io/library/alpine".parse().unwrap();

        assert!(mirror.serves(&docker_hub));
        assert!(!mirror.serves(&other));
    }
}
