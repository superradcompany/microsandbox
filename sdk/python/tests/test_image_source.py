"""Unit tests for explicit image source dataclasses."""

from __future__ import annotations

from inspect import Parameter, signature

import pytest

from microsandbox import (
    DiskImageFormat,
    FlatClone,
    Image,
    ImageSource,
    ImageSourceKind,
    RootDisk,
    RootDiskConfig,
    Sandbox,
)


def test_oci_accepts_root_disk_int() -> None:
    image = Image.oci("python:3.12", root_disk=8192)

    assert isinstance(image, ImageSource)
    assert image._type is ImageSourceKind.OCI
    assert image._reference == "python:3.12"
    assert image._root_disk == 8192
    assert image._to_image_str() == "python:3.12"


def test_oci_accepts_managed_root_disk() -> None:
    image = Image.oci("python:3.12", root_disk=RootDisk.managed(8192))

    assert isinstance(image._root_disk, RootDiskConfig)
    assert image._root_disk._to_dict() == {"kind": "managed", "size_mib": 8192}


def test_oci_accepts_tmpfs_root_disk() -> None:
    image = Image.oci("python:3.12", root_disk=RootDisk.tmpfs(512))

    assert isinstance(image._root_disk, RootDiskConfig)
    assert image._root_disk._to_dict() == {"kind": "tmpfs", "size_mib": 512}


def test_oci_accepts_disk_image_root_disk() -> None:
    image = Image.oci(
        "python:3.12",
        root_disk=RootDisk.disk("./scratch.img", format=DiskImageFormat.RAW, fstype="ext4"),
    )

    assert isinstance(image._root_disk, RootDiskConfig)
    assert image._root_disk._to_dict() == {
        "kind": "disk-image",
        "path": "./scratch.img",
        "format": "raw",
        "fstype": "ext4",
    }


def test_oci_accepts_flat_root_disk() -> None:
    image = Image.oci(
        "python:3.12",
        root_disk=RootDisk.flat(8192, fstype="ext4", clone=FlatClone.REFLINK),
    )

    assert isinstance(image._root_disk, RootDiskConfig)
    assert image._root_disk._to_dict() == {
        "kind": "flat",
        "size_mib": 8192,
        "fstype": "ext4",
        "clone": "reflink",
    }


def test_oci_accepts_deprecated_upper_size_mib_alias() -> None:
    image = Image.oci("python:3.12", upper_size_mib=8192)

    assert isinstance(image, ImageSource)
    assert image._upper_size_mib == 8192
    # The alias normalizes to a managed root disk.
    root_disk = image._root_disk
    assert isinstance(root_disk, RootDiskConfig)
    assert root_disk._to_dict() == {"kind": "managed", "size_mib": 8192}


def test_oci_rejects_root_disk_and_upper_size_mib_together() -> None:
    with pytest.raises(ValueError):
        Image.oci("python:3.12", root_disk=8192, upper_size_mib=8192)


def test_oci_rejects_raw_root_disk_dict() -> None:
    with pytest.raises(TypeError, match="RootDiskConfig"):
        Image.oci("python:3.12", root_disk={"kind": "tmpfs"})  # type: ignore[arg-type]


def test_oci_rejects_bool_root_disk_size() -> None:
    with pytest.raises(TypeError, match="RootDiskConfig"):
        Image.oci("python:3.12", root_disk=True)


def test_direct_image_source_rejects_bool_root_disk_size() -> None:
    image = ImageSource(
        _type=ImageSourceKind.OCI,
        _reference="python:3.12",
        _root_disk=True,
    )

    with pytest.raises(TypeError, match="RootDiskConfig"):
        Sandbox.create("root-disk-boundary", image=image)


def test_image_namespace_includes_cache_management() -> None:
    assert hasattr(Image, "get")
    assert hasattr(Image, "list")
    assert hasattr(Image, "inspect")
    assert hasattr(Image, "remove")

    parameters = signature(Image.prune).parameters
    assert tuple(parameters) == ("dangling_only", "cache_dir")
    assert parameters["dangling_only"].kind is Parameter.KEYWORD_ONLY
    assert parameters["dangling_only"].default is False
    assert parameters["cache_dir"].kind is Parameter.KEYWORD_ONLY
    assert parameters["cache_dir"].default is None
