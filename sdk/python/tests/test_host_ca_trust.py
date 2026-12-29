"""Host CA trust reaches the native network configuration."""

from microsandbox import Network


def test_host_ca_trust_is_serialized_when_enabled() -> None:
    assert Network(trust_host_cas=True)._to_dict()["trust_host_cas"] is True


def test_host_ca_trust_is_off_by_default() -> None:
    assert Network().trust_host_cas is False
    assert "trust_host_cas" not in Network()._to_dict()
