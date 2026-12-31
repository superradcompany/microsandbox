"""Credential values must not appear in Python representations."""

from __future__ import annotations

from microsandbox import RegistryAuth, Secret


def test_secret_entry_repr_redacts_value() -> None:
    secret = Secret.env(
        "API_KEY",
        value="sentinel-secret-value",
        allow=("api.example.com",),
    )

    rendered = repr(secret)
    assert "API_KEY" in rendered
    assert "sentinel-secret-value" not in rendered
    assert secret._to_dict()["value"] == "sentinel-secret-value"


def test_registry_auth_repr_redacts_password() -> None:
    auth = RegistryAuth.basic("builder", "sentinel-registry-password")

    rendered = repr(auth)
    assert "builder" in rendered
    assert "sentinel-registry-password" not in rendered
    assert "<redacted>" in rendered
    assert auth._to_dict() == {
        "username": "builder",
        "password": "sentinel-registry-password",
    }
