//! Release asset URLs.

use crate::{AGENTD_BINARY, GITHUB_ORG, MICROSANDBOX_REPO, MSB_BINARY};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Returns the GitHub release download URL for libkrunfw.
pub fn libkrunfw_download_url(version: &str, arch: &str, os: &str) -> String {
    let (target_os, ext) = if os == "macos" {
        ("darwin", "dylib")
    } else if os == "windows" {
        ("windows", "dll")
    } else {
        ("linux", "so")
    };

    format!(
        "https://github.com/{GITHUB_ORG}/{MICROSANDBOX_REPO}/releases/download/v{version}/libkrunfw-{target_os}-{arch}.{ext}"
    )
}

/// Returns the GitHub release download URL for the agentd binary.
pub fn agentd_download_url(version: &str, arch: &str) -> String {
    format!(
        "https://github.com/{GITHUB_ORG}/{MICROSANDBOX_REPO}/releases/download/v{version}/{AGENTD_BINARY}-{arch}"
    )
}

/// Returns the GitHub release download URL for the microsandbox bundle tarball.
pub fn bundle_download_url(version: &str, arch: &str, os: &str) -> String {
    let target_os = release_target_os(os);
    format!(
        "https://github.com/{GITHUB_ORG}/{MICROSANDBOX_REPO}/releases/download/v{version}/{MICROSANDBOX_REPO}-{target_os}-{arch}.tar.gz"
    )
}

/// Returns the GitHub release download URL for the standalone `msb` executable.
pub fn msb_binary_download_url(version: &str, arch: &str, os: &str) -> String {
    let target_os = release_target_os(os);
    let ext = if os == "windows" { ".exe" } else { "" };
    format!(
        "https://github.com/{GITHUB_ORG}/{MICROSANDBOX_REPO}/releases/download/v{version}/{MSB_BINARY}-{target_os}-{arch}{ext}"
    )
}

/// Returns the GitHub release download URL for the lean cross-platform `wasm` bundle.
pub fn wasm_bundle_download_url(version: &str, os: &str) -> String {
    let ext = if os == "windows" { "zip" } else { "tar.gz" };
    format!(
        "https://github.com/{GITHUB_ORG}/{MICROSANDBOX_REPO}/releases/download/v{version}/msb-wasm-bundle.{ext}"
    )
}

/// Returns the GitHub release download URL for the standalone `wasm` SEA worker archive.
pub fn wasm_worker_download_url(version: &str, arch: &str, os: &str) -> String {
    let target_os = release_target_os(os);
    let ext = if os == "windows" { "zip" } else { "tar.gz" };
    format!(
        "https://github.com/{GITHUB_ORG}/{MICROSANDBOX_REPO}/releases/download/v{version}/msb-wasm-worker-{target_os}-{arch}.{ext}"
    )
}

/// Returns the GitHub release download URL for `checksums.sha256`.
pub fn checksums_download_url(version: &str) -> String {
    format!(
        "https://github.com/{GITHUB_ORG}/{MICROSANDBOX_REPO}/releases/download/v{version}/checksums.sha256"
    )
}

fn release_target_os(os: &str) -> &'static str {
    if os == "macos" {
        "darwin"
    } else if os == "windows" {
        "windows"
    } else {
        "linux"
    }
}
