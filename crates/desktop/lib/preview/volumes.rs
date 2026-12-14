//! Small, explicit filesystem fixture for the design preview.

use crate::domain::{VolumeContents, VolumeEntry, VolumeEntryKind, VolumeTarget};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Browse illustrative cache files; newly created preview volumes begin empty.
pub(crate) fn volume_contents(name: &str, target: &VolumeTarget) -> Result<VolumeContents, String> {
    let readme = "# Package cache\n\nReusable files shared across sandbox sessions.\n\n## Contents\n\n- **pip/** stores downloaded Python packages.\n- `cache.py` shows how to use the cache.\n\n## Example\n\n```python\nfrom pathlib import Path\n\ncache = Path(\"/cache/pip\")\ncache.mkdir(parents=True, exist_ok=True)\n```\n";
    let code = "from pathlib import Path\n\ndef cached_packages(root: str) -> list[str]:\n    \"\"\"List packages available in the shared cache.\"\"\"\n    cache = Path(root) / \"pip\"\n    return sorted(item.name for item in cache.iterdir())\n\nprint(cached_packages(\"/cache\"))\n";
    match target {
        VolumeTarget::Folder(path) if path == "/" && name == "package-cache" => {
            Ok(VolumeContents::Folder(vec![
                VolumeEntry {
                    path: "/pip".into(),
                    kind: VolumeEntryKind::Folder,
                    size: 0,
                },
                VolumeEntry {
                    path: "/cache.py".into(),
                    kind: VolumeEntryKind::File,
                    size: code.len() as u64,
                },
                VolumeEntry {
                    path: "/README.md".into(),
                    kind: VolumeEntryKind::File,
                    size: readme.len() as u64,
                },
            ]))
        }
        VolumeTarget::Folder(path)
            if path == "/" || (name == "package-cache" && path == "/pip") =>
        {
            Ok(VolumeContents::Folder(vec![]))
        }
        VolumeTarget::File(path) if name == "package-cache" && path == "/README.md" => {
            Ok(VolumeContents::Text(readme.into()))
        }
        VolumeTarget::File(path) if name == "package-cache" && path == "/cache.py" => {
            Ok(VolumeContents::Text(code.into()))
        }
        _ => Err("This location does not exist in the preview.".into()),
    }
}
