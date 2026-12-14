//! Reusable storage metadata displayed by the desktop.

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Storage implementation reported by the local runtime.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VolumeStorage {
    /// A reusable host-backed directory.
    Directory,
    /// A filesystem in a virtual disk.
    Disk,
}

/// One volume in the authoritative catalog or explicit design preview.
#[derive(Clone, Debug)]
pub(crate) struct VolumeSummary {
    /// Unique catalog name.
    pub name: String,
    /// Most recently measured used storage.
    pub used_bytes: u64,
    /// Storage implementation.
    pub storage: VolumeStorage,
    /// Provisioned disk capacity, when applicable.
    pub capacity_bytes: Option<u64>,
}

/// Kind of entry in a volume folder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VolumeEntryKind {
    /// Navigable directory.
    Folder,
    /// Regular file eligible for a bounded text preview.
    File,
    /// Link displayed without following its target.
    Link,
    /// Device, socket, or unsupported entry.
    Other,
}

/// One immediate child of a volume folder.
#[derive(Clone, Debug)]
pub(crate) struct VolumeEntry {
    /// Absolute slash-separated path within the volume.
    pub path: String,
    /// Filesystem entry kind.
    pub kind: VolumeEntryKind,
    /// Recorded file size in bytes.
    pub size: u64,
}

/// Location requested by the volume browser.
#[derive(Clone, Debug)]
pub(crate) enum VolumeTarget {
    /// List a directory.
    Folder(String),
    /// Preview one regular UTF-8 file.
    File(String),
}

/// Successfully loaded volume content.
#[derive(Clone, Debug)]
pub(crate) enum VolumeContents {
    /// Immediate folder children, sorted with directories first.
    Folder(Vec<VolumeEntry>),
    /// Bounded, read-only text preview.
    Text(String),
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl VolumeTarget {
    /// Return the volume-relative location represented by this request.
    pub(crate) fn path(&self) -> &str {
        match self {
            Self::Folder(path) | Self::File(path) => path,
        }
    }

    /// Return the containing folder, clamped at the volume root.
    pub(crate) fn parent(&self) -> Self {
        let path = self.path().trim_end_matches('/');
        let parent = path
            .rsplit_once('/')
            .map(|(parent, _)| parent)
            .unwrap_or("");
        Self::Folder(if parent.is_empty() {
            "/".into()
        } else {
            parent.into()
        })
    }
}

impl VolumeEntryKind {
    /// Label for a filesystem entry.
    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::Folder => "Folder",
            Self::File => "File",
            Self::Link => "Link",
            Self::Other => "Other",
        }
    }
}

impl VolumeStorage {
    /// Human-readable storage type.
    pub(crate) fn title(self) -> &'static str {
        match self {
            Self::Directory => "Directory",
            Self::Disk => "Disk",
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Format measured bytes without rounding small nonempty volumes down to zero.
pub(crate) fn storage_size(bytes: u64) -> String {
    for (unit, divisor) in [
        ("TiB", 1_u64 << 40),
        ("GiB", 1 << 30),
        ("MiB", 1 << 20),
        ("KiB", 1 << 10),
    ] {
        if bytes >= divisor {
            return format!("{:.1} {unit}", bytes as f64 / divisor as f64);
        }
    }
    format!("{bytes} B")
}
