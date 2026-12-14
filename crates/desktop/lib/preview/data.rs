//! Deterministic sample sandboxes and workspace files; no host I/O.

use crate::domain::{Checkpoint, Network, Sandbox, Status};

/// Create the sample workspace as filename and UTF-8 content pairs.
pub(crate) fn sample_files() -> Vec<(String, String)> {
    [
        (
            "main.py",
            "from pathlib import Path\n\nprint(\"Reading 12 documents…\")\nPath(\"summary.md\").write_text(\"An experiment worth keeping.\")\n",
        ),
        ("requirements.txt", "requests==2.32.3\n"),
        ("summary.md", "# Research notes\n\nAn experiment worth keeping.\n"),
        ("README.md", "# Sandbox workspace\n\nFiles here belong to the sandbox.\n"),
    ]
    .into_iter()
    .map(|(name, value)| (name.into(), value.into()))
    .collect()
}

/// Create the initial three sandboxes, including illustrative activity and checkpoints.
pub(crate) fn sandboxes() -> Vec<Sandbox> {
    let files = sample_files();
    [
        (
            "research-agent",
            "python:3.12",
            Status::Running,
            2,
            2048,
            Network::Selected,
        ),
        (
            "web-playground",
            "node:22",
            Status::Running,
            2,
            2048,
            Network::Public,
        ),
        (
            "clean-room",
            "ubuntu:24.04",
            Status::Stopped,
            1,
            1024,
            Network::None,
        ),
    ]
    .into_iter()
    .enumerate()
    .map(
        |(i, (name, image, status, cpus, memory, network))| Sandbox {
            name: name.into(),
            image: image.into(),
            status,
            cpus,
            memory,
            network,
            domains: if i == 0 {
                vec![
                    "api.github.com".into(),
                    "pypi.org".into(),
                    "files.pythonhosted.org".into(),
                ]
            } else {
                vec![]
            },
            shared: false,
            secret: i == 0,
            ports: if i == 1 { vec!["3000".into()] } else { vec![] },
            files: files.clone(),
            checkpoints: if i == 0 {
                vec![
                    Checkpoint {
                        reference: String::new(),
                        name: "Ready to explore".into(),
                        time: "12 minutes ago".into(),
                        files: files.clone(),
                    },
                    Checkpoint {
                        reference: String::new(),
                        name: "Fresh environment".into(),
                        time: "35 minutes ago".into(),
                        files: files.clone(),
                    },
                ]
            } else {
                vec![]
            },
            events: if i == 0 {
                vec![
                    "Installed project dependencies".into(),
                    "Saved checkpoint “Ready to explore”".into(),
                    "Sandbox created".into(),
                ]
            } else if i == 1 {
                vec![
                    "Development server listening on port 3000".into(),
                    "Sandbox created".into(),
                ]
            } else {
                vec!["Sandbox stopped. Files kept.".into()]
            },
            output: if i == 0 {
                vec![
                    "$ python main.py".into(),
                    "Reading 12 documents…".into(),
                    "✓ Summary written to /workspace/summary.md".into(),
                    "Ready for your next experiment.".into(),
                ]
            } else if i == 1 {
                vec![
                    "$ npm run dev".into(),
                    "Vite development server ready".into(),
                    "Local: http://localhost:3000".into(),
                ]
            } else {
                vec![]
            },
        },
    )
    .collect()
}

/// Images shown before the user adds any session-local entries.
pub(crate) fn images() -> Vec<(String, String, String)> {
    vec![
        (
            "python:3.12".into(),
            "Python scripts and automation".into(),
            "341 MB".into(),
        ),
        (
            "node:22".into(),
            "Web apps and JavaScript tools".into(),
            "412 MB".into(),
        ),
        (
            "ubuntu:24.04".into(),
            "A familiar Linux environment".into(),
            "78 MB".into(),
        ),
    ]
}
