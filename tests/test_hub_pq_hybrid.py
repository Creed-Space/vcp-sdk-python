"""Ed25519+ML-DSA-65 hybrid publisher keys and sidecars (creed-hybrid-sig-v1)."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest
from conftest import TEST_REF, make_sidecar, public_pem
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vcp.hub.errors import VerificationError
from vcp.hub.keys import PINNED_PUBLISHER_KEYS
from vcp.hub.verify import (
    ARTIFACT_SIG_VERSION,
    HYBRID_ALGORITHM,
    HYBRID_KEY_PREFIX,
    INDEX_CONTEXT,
    _HybridPublicKey,
    artifact_message_context,
    countersign_message_context,
    verify_artifact_bytes,
    verify_countersignature,
    verify_detached,
)

mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

VECTORS = json.loads((Path(__file__).parent / "fixtures" / "hybrid_sig_vectors.json").read_text(encoding="utf-8"))
HYBRID_KEY_ID = "test-hybrid-signer"


def _verify_raw(public_key: bytes, message: bytes, signature: bytes) -> bool:
    try:
        _HybridPublicKey(public_key).verify(signature, message)
    except Exception:
        return False
    return len(public_key) == 1984


def test_vector_constants() -> None:
    assert VECTORS["alg_id"] == HYBRID_ALGORITHM
    assert HYBRID_KEY_PREFIX == VECTORS["prefix_id"] + ":"
    assert VECTORS["mldsa_context"] == ""


@pytest.mark.parametrize("vector", VECTORS["vectors"] + VECTORS["negative"])
def test_shared_vectors(vector: dict) -> None:
    result = _verify_raw(
        bytes.fromhex(vector["public_key_hex"]),
        bytes.fromhex(vector["message_hex"]),
        bytes.fromhex(vector["signature_hex"]),
    )
    assert result is vector["valid"]
    if "ed25519_seed_hex" in vector:
        ed = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(vector["ed25519_seed_hex"]))
        ml = mldsa.MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(vector["mldsa65_seed_hex"]))
        derived = ed.public_key().public_bytes_raw() + ml.public_key().public_bytes_raw()
        assert derived.hex() == vector["public_key_hex"]


class _HybridSigner:
    def __init__(self) -> None:
        self.ed = Ed25519PrivateKey.generate()
        self.ml = mldsa.MLDSA65PrivateKey.from_seed_bytes(b"\x42" * 32)

    @property
    def pin(self) -> str:
        raw = self.ed.public_key().public_bytes_raw() + self.ml.public_key().public_bytes_raw()
        return HYBRID_KEY_PREFIX + base64.b64encode(raw).decode("ascii")

    def sign(self, message: bytes) -> bytes:
        return self.ed.sign(message) + self.ml.sign(message)

    def sidecar(self, content: bytes, message: bytes, *, ref: str | None = None, **overrides) -> bytes:
        data = {
            "version": ARTIFACT_SIG_VERSION if ref else 1,
            "algorithm": HYBRID_ALGORITHM,
            "key_id": HYBRID_KEY_ID,
            "content_hash": hashlib.sha256(content).hexdigest(),
            "signature": base64.b64encode(self.sign(message)).decode("ascii"),
        }
        if ref:
            data["ref"] = ref
        data.update(overrides)
        return json.dumps(data).encode("utf-8")


@pytest.fixture
def hybrid(monkeypatch) -> _HybridSigner:
    signer = _HybridSigner()
    monkeypatch.setitem(PINNED_PUBLISHER_KEYS, HYBRID_KEY_ID, signer.pin)
    return signer


def test_hybrid_artifact_verifies(hybrid: _HybridSigner) -> None:
    content = b"# constitution\n"
    sidecar = hybrid.sidecar(content, artifact_message_context(TEST_REF) + content, ref=TEST_REF)
    verified = verify_artifact_bytes(content, sidecar, ref=TEST_REF)
    assert verified.key_id == HYBRID_KEY_ID
    assert verified.public_key_pem == hybrid.pin
    assert verify_artifact_bytes(content, sidecar, ref=TEST_REF, require_pq=True).key_id == HYBRID_KEY_ID


def test_hybrid_detached_and_countersignature(hybrid: _HybridSigner) -> None:
    content = b'{"artifacts": []}'
    sidecar = hybrid.sidecar(content, INDEX_CONTEXT + content)
    assert verify_detached(content, sidecar, INDEX_CONTEXT, "index").key_id == HYBRID_KEY_ID
    counter = hybrid.sidecar(content, countersign_message_context(TEST_REF) + content)
    assert verify_countersignature(content, counter, TEST_REF).key_id == HYBRID_KEY_ID


def test_hybrid_key_rejects_ed25519_sidecar_and_halves(hybrid: _HybridSigner) -> None:
    content = b"body"
    message = artifact_message_context(TEST_REF) + content
    full = hybrid.sign(message)
    # Ed25519-only signature declared as Ed25519 under the hybrid key id.
    with pytest.raises(VerificationError, match="does not match"):
        verify_artifact_bytes(
            content,
            hybrid.sidecar(
                content, message, ref=TEST_REF, algorithm="Ed25519", signature=base64.b64encode(full[:64]).decode()
            ),
            ref=TEST_REF,
        )
    # Ed25519 half only, declared hybrid: wrong length.
    with pytest.raises(VerificationError, match="exactly 3373 bytes"):
        verify_artifact_bytes(
            content,
            hybrid.sidecar(content, message, ref=TEST_REF, signature=base64.b64encode(full[:64]).decode()),
            ref=TEST_REF,
        )
    # Tampered ML-DSA half.
    tampered = bytearray(full)
    tampered[200] ^= 1
    with pytest.raises(VerificationError, match="FAILED"):
        verify_artifact_bytes(
            content,
            hybrid.sidecar(content, message, ref=TEST_REF, signature=base64.b64encode(bytes(tampered)).decode()),
            ref=TEST_REF,
        )


def test_ed25519_key_rejects_hybrid_sidecar_and_require_pq(monkeypatch, pinned_test_key, test_private_key) -> None:
    content = b"body"
    message = artifact_message_context(TEST_REF) + content
    classic = make_sidecar(content, test_private_key, ref=TEST_REF)
    assert verify_artifact_bytes(content, classic, ref=TEST_REF).key_id == pinned_test_key
    with pytest.raises(VerificationError, match="post-quantum policy"):
        verify_artifact_bytes(content, classic, ref=TEST_REF, require_pq=True)
    monkeypatch.setenv("VCP_HUB_REQUIRE_PQ", "1")
    with pytest.raises(VerificationError, match="post-quantum policy"):
        verify_artifact_bytes(content, classic, ref=TEST_REF)
    monkeypatch.delenv("VCP_HUB_REQUIRE_PQ")
    signer = _HybridSigner()
    data = json.loads(classic)
    data["algorithm"] = HYBRID_ALGORITHM
    data["signature"] = base64.b64encode(signer.sign(message)).decode()
    with pytest.raises(VerificationError, match="does not match"):
        verify_artifact_bytes(content, json.dumps(data).encode(), ref=TEST_REF)


def test_currently_pinned_production_keys_are_unchanged() -> None:
    assert sorted(PINNED_PUBLISHER_KEYS) == ["constitution-signer", "constitution-signer-backup"]
    for pem in PINNED_PUBLISHER_KEYS.values():
        assert pem.startswith("-----BEGIN PUBLIC KEY-----")
    assert public_pem  # conftest helper stays importable


def test_namespace_registry_accepts_hybrid_community_keys(test_private_key, pinned_test_key) -> None:
    from conftest import TEST_KEY_ID, make_detached_sidecar, make_registry_doc

    from vcp.hub.namespace_registry import FOUNDER_NAMESPACE, parse_namespace_registry
    from vcp.hub.verify import NS_REGISTRY_CONTEXT

    signer = _HybridSigner()
    doc = make_registry_doc(
        {
            FOUNDER_NAMESPACE: {TEST_KEY_ID: public_pem(test_private_key)},
            "acme": {"acme-hybrid": signer.pin},
        }
    )
    sidecar = make_detached_sidecar(doc, test_private_key, NS_REGISTRY_CONTEXT, key_id=TEST_KEY_ID)
    registry = parse_namespace_registry(doc, sidecar)
    keys = registry.publisher_keys("acme")
    assert keys == {"acme-hybrid": signer.pin}
    content = b"community artifact"
    ref = "acme/thing@1.0.0"
    signed = signer.sidecar(content, artifact_message_context(ref) + content, ref=ref)
    signed = signed.replace(HYBRID_KEY_ID.encode(), b"acme-hybrid")
    assert verify_artifact_bytes(content, signed, publisher_keys=keys, ref=ref).key_id == "acme-hybrid"
