"""TLS interception settings survive SDK configuration serialization."""

import pytest

from microsandbox import Network, TlsConfig


@pytest.mark.parametrize("block", [True, False])
def test_explicit_block_quic_is_preserved(block: bool) -> None:
    network = Network(tls=TlsConfig(block_quic=block))._to_dict()
    assert network["tls"]["block_quic"] is block


def test_omitted_block_quic_keeps_the_runtime_default() -> None:
    assert TlsConfig().block_quic is None
    assert "block_quic" not in Network(tls=TlsConfig())._to_dict()["tls"]
