//! Test homes must satisfy the same catalog path protection as production homes.

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(crate) fn private_home() -> tempfile::TempDir {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = tempfile::Builder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Set the requested mode at creation, independent of the invoking shell's umask.
        builder.permissions(std::fs::Permissions::from_mode(0o700));
    }
    builder.tempdir().expect("create protected test home")
}
