//! Call-time anchoring for local host paths crossing the N-API boundary.

use std::path::{Path, PathBuf};

use napi::bindgen_prelude::Result;

use crate::error::to_napi_error;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Make a local host path absolute against the JavaScript caller's working
/// directory before future work is scheduled on another thread.
///
/// Empty paths remain unchanged so later validation reports the original value.
/// `std::path::absolute` preserves symlink-sensitive components and `..`.
pub(crate) fn anchor_local_host_path(path: &str) -> Result<PathBuf> {
    let path = Path::new(path);
    if path.as_os_str().is_empty() {
        return Ok(PathBuf::new());
    }
    std::path::absolute(path).map_err(|error| to_napi_error(error.into()))
}

/// String form for builders that retain host paths across JavaScript calls.
pub(crate) fn anchor_local_host_path_string(path: &str) -> Result<String> {
    let path = anchor_local_host_path(path)?;
    let display = path.display().to_string();
    path.into_os_string().into_string().map_err(|_| {
        napi::Error::from_reason(format!("cannot encode host path as UTF-8: {display}"))
    })
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_absolute_paths_are_preserved() {
        assert_eq!(anchor_local_host_path("").unwrap(), PathBuf::new());
        let absolute = std::env::temp_dir().join("msb-anchor-test");
        let absolute = absolute.to_str().unwrap();
        assert_eq!(
            anchor_local_host_path(absolute).unwrap(),
            PathBuf::from(absolute)
        );
    }

    #[test]
    fn relative_paths_anchor_without_collapsing_parent_components() {
        let cwd = std::env::current_dir().unwrap();
        let anchored = anchor_local_host_path("link/../archive.tar").unwrap();
        assert_eq!(anchored, cwd.join("link/../archive.tar"));
    }
}
