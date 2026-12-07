"""Fail-secure Ed25519 + sha256 verification of Creed Commons artifacts.

A pinned or namespace key may also be an ``Ed25519+ML-DSA-65`` hybrid key
(``ed25519+mldsa65:<base64>`` of the 1984-byte Ed25519 || ML-DSA-65 public key,
under its own key id). A hybrid key accepts only a sidecar whose ``algorithm``
is ``Ed25519+ML-DSA-65`` and whose ``signature`` is the 3373-byte Ed25519 ||
ML-DSA-65 signature over the same domain-separated bytes; both halves must
verify. An Ed25519 key accepts only ``Ed25519`` sidecars, exactly as before.
Set ``VCP_HUB_REQUIRE_PQ=1`` (or pass ``require_pq=True``) to refuse Ed25519-only
signer keys.

Every path through this module either returns a fully verified artifact or raises
:class:`VerificationError`. There is no partial trust: unknown signer key, missing
signature, hash mismatch, malformed sidecar, or the ``cryptography`` package being
unavailable all refuse identically (fail closed, mirroring the platform's
``verify_event_signature`` behaviour).

Artifact content is treated strictly as bytes. Nothing here imports, parses as
code, evals, or executes artifact content.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
from dataclasses import dataclass
from typing import Any

from .._json import loads_strict
from .errors import VerificationError
from .keys import PINNED_PUBLISHER_KEYS

SUPPORTED_ALGORITHM = "Ed25519"
HYBRID_ALGORITHM = "Ed25519+ML-DSA-65"
HYBRID_KEY_PREFIX = "ed25519+mldsa65:"
SUPPORTED_ALGORITHMS = frozenset({SUPPORTED_ALGORITHM, HYBRID_ALGORITHM})
HYBRID_PUBLIC_KEY_LENGTH = 32 + 1952
HYBRID_SIGNATURE_LENGTH = 64 + 3309
_SIGNATURE_LENGTHS = {SUPPORTED_ALGORITHM: 64, HYBRID_ALGORITHM: HYBRID_SIGNATURE_LENGTH}
SUPPORTED_SIG_VERSION = 1
MAX_SIGNATURE_SIDECAR_BYTES = 64 * 1024
MAX_KEY_ID_LENGTH = 128
MAX_SIGNED_AT_LENGTH = 128
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
# Canonical namespace/id@MAJOR.MINOR.PATCH (mirrors NAMESPACE_RE / ARTIFACT_ID_RE /
# VERSION_RE in registry.py, which cannot be imported here without a cycle).
# Every ref that enters a signed message must fullmatch this.
_REF_RE = re.compile(r"[a-z][a-z0-9-]{0,63}/[a-z][a-z0-9_]{0,63}@[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}\Z")
# Artifact publisher sidecars: v2 signs ARTIFACT_CONTEXT || ref || NUL || content
# and names the ref it is bound to; v1 (legacy) signed raw content only.
ARTIFACT_SIG_VERSION = 2
LEGACY_ARTIFACT_SIG_VERSION = 1


# Domain separation: every document type signs CONTEXT || payload, never raw
# content, so no signature of one kind can be replayed as another. Artifact
# and counter-signature contexts are additionally bound to namespace/id@version.
# The one exception is the pinned legacy v1 artifact set below.
COUNTERSIGN_CONTEXT = b"creed-commons-verified-tier-v1\x00"
NS_REGISTRY_CONTEXT = b"creed-commons-namespace-registry-v1\x00"
INDEX_CONTEXT = b"creed-commons-index-v1\x00"
ARTIFACT_CONTEXT = b"creed-commons-artifact-v2\x00"

# Grandfathered v1 (content-only, unbound) publisher signatures: the artifacts
# shipped in vcp-hub before ref-bound signing existed, pinned by exact ref AND
# content hash. A v1 sidecar verifies ONLY for these pairs, so already-signed
# bytes can never be republished under another namespace/id/version, and no
# other root-signed message (index, registry, counter-signature) can pose as an
# artifact. Empty this map once the shipped artifacts are re-signed as v2.
LEGACY_UNBOUND_ARTIFACT_PINS: dict[str, str] = {
    "creed-space/accountability_amendment_risk_checks@1.0.0": (
        "c2d890e9cc95f2c0efa58562e1e632ec962bc143100a27f5ea8ee8c7d4d8186d"
    ),
    "creed-space/anti_gaslighting@1.0.0": "6c42db09b29417b18cc299ba6f7279f7e1ef781992a8a27067153240f8478df5",
    "creed-space/no_undue_influence@1.0.0": "da8acb3cd6a9e77797cbde1569bb537daebe59e2a2b3a5dcc84f8dbdf6e5fdeb",
    "creed-space/pseudonymity_protection@1.0.0": "d4895a48928602ab019ef17faa3ddbe04081085080942085e549c3b1f3de16a3",
    "creed-space/uef@1.0.0": "11de95ff8df417474551904b3e18066cdff5eab6bc3465eb14e41800e9f15a78",
}


@dataclass(frozen=True)
class VerifiedArtifact:
    """Proof-of-verification record for one artifact."""

    key_id: str
    content_sha256: str
    signed_at: str | None
    public_key_pem: str = ""  # the exact PEM that verified; pinned by vcp.lock


def _require_pq_default() -> bool:
    return os.environ.get("VCP_HUB_REQUIRE_PQ", "").strip().lower() in {"1", "true", "yes", "on"}


class _HybridPublicKey:
    """Ed25519 || ML-DSA-65 public key; ``verify`` requires BOTH halves."""

    def __init__(self, raw: bytes) -> None:
        self.raw = raw

    def verify(self, signature: bytes, message: bytes) -> None:
        from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        if len(signature) != HYBRID_SIGNATURE_LENGTH:
            raise InvalidSignature
        try:
            from cryptography.hazmat.primitives.asymmetric import mldsa
        except ImportError as exc:
            raise VerificationError(
                "this hybrid (Ed25519+ML-DSA-65) key needs a 'cryptography' release with ML-DSA "
                "(the mldsa module; verified with 50.0 and 51.0); refusing"
            ) from exc
        classical_valid = True
        try:
            Ed25519PublicKey.from_public_bytes(self.raw[:32]).verify(signature[:64], message)
        except (InvalidSignature, ValueError):
            classical_valid = False
        try:
            pq_key = mldsa.MLDSA65PublicKey.from_public_bytes(self.raw[32:])
        except UnsupportedAlgorithm as exc:
            raise VerificationError("ML-DSA-65 is unavailable on this cryptography backend; refusing") from exc
        except ValueError:
            raise InvalidSignature from None
        pq_valid = True
        try:
            pq_key.verify(signature[64:], message)
        except InvalidSignature:
            pq_valid = False
        if not (classical_valid and pq_valid):
            raise InvalidSignature


def _load_hybrid_key(key_id: str, value: str) -> _HybridPublicKey:
    try:
        raw = base64.b64decode(value[len(HYBRID_KEY_PREFIX) :], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise VerificationError(f"pinned hybrid key {key_id!r} is not valid base64") from exc
    if len(raw) != HYBRID_PUBLIC_KEY_LENGTH:
        raise VerificationError(f"pinned hybrid key {key_id!r} must decode to exactly {HYBRID_PUBLIC_KEY_LENGTH} bytes")
    return _HybridPublicKey(raw)


def _key_algorithm(pem: str) -> str:
    return HYBRID_ALGORITHM if pem.startswith(HYBRID_KEY_PREFIX) else SUPPORTED_ALGORITHM


def _load_public_key(key_id: str, publisher_keys: dict[str, str] | None = None):  # -> Ed25519PublicKey
    """Load a trusted publisher key. Unknown key ids and missing crypto refuse.

    A value tagged ``ed25519+mldsa65:`` loads as an Ed25519+ML-DSA-65 hybrid key;
    any other value must be an Ed25519 SubjectPublicKeyInfo PEM.

    ``publisher_keys`` scopes trust to one namespace's registered keys (from a
    root-verified namespace registry). ``None`` means the pinned ROOT allowlist.
    """
    if not isinstance(key_id, str) or not key_id or len(key_id) > MAX_KEY_ID_LENGTH:
        raise VerificationError("signature key_id must be a non-empty string of at most 128 characters")
    if publisher_keys is not None and not isinstance(publisher_keys, dict):
        raise VerificationError("publisher_keys must be a key id to PEM mapping")
    trusted = PINNED_PUBLISHER_KEYS if publisher_keys is None else publisher_keys
    pem = trusted.get(key_id)
    if pem is None:
        scope = "pinned publisher allowlist" if publisher_keys is None else "keys registered for this namespace"
        raise VerificationError(
            f"signer key id {key_id!r} is not in the {scope}; "
            "refusing (unknown keys are never trusted, even with a valid signature)"
        )
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import load_pem_public_key
    except ImportError as exc:  # fail secure: no crypto, no trust
        raise VerificationError(
            "the 'cryptography' package is unavailable; refusing to treat the "
            "artifact as verified (install this checkout with the [hub] extra)"
        ) from exc
    if not isinstance(pem, str):
        raise VerificationError(f"pinned key {key_id!r} is not a PEM string")
    if pem.startswith(HYBRID_KEY_PREFIX):
        return _load_hybrid_key(key_id, pem), pem
    try:
        key = load_pem_public_key(pem.encode("ascii"))
    except (UnicodeEncodeError, ValueError, TypeError) as exc:
        raise VerificationError(f"pinned key {key_id!r} failed to load: {exc}") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise VerificationError(f"pinned key {key_id!r} is not an Ed25519 key")
    return key, pem


def parse_signature_sidecar(
    sig_bytes: bytes,
    allowed_versions: frozenset[int] = frozenset({SUPPORTED_SIG_VERSION}),
) -> dict[str, Any]:
    """Parse and structurally validate a ``.ed25519.sig`` JSON sidecar."""
    if not isinstance(sig_bytes, bytes):
        raise VerificationError("signature sidecar must be bytes")
    if len(sig_bytes) > MAX_SIGNATURE_SIDECAR_BYTES:
        raise VerificationError(f"signature sidecar exceeds size cap of {MAX_SIGNATURE_SIDECAR_BYTES} bytes")
    try:
        sig_data = loads_strict(sig_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise VerificationError(f"signature sidecar is not valid JSON: {exc}") from exc
    if not isinstance(sig_data, dict):
        raise VerificationError("signature sidecar must be a JSON object")
    version = sig_data.get("version")
    if type(version) is not int or version not in allowed_versions:
        raise VerificationError(f"unsupported signature sidecar version {sig_data.get('version')!r}")
    if sig_data.get("algorithm") not in SUPPORTED_ALGORITHMS:
        raise VerificationError(
            f"unsupported signature algorithm {sig_data.get('algorithm')!r}; only {SUPPORTED_ALGORITHM} "
            f"or {HYBRID_ALGORITHM} is accepted"
        )
    for field in ("key_id", "content_hash", "signature"):
        if not isinstance(sig_data.get(field), str) or not sig_data[field]:
            raise VerificationError(f"signature sidecar missing field {field!r}")
    if len(sig_data["key_id"]) > MAX_KEY_ID_LENGTH:
        raise VerificationError("signature sidecar key_id is too long")
    if _SHA256_RE.fullmatch(sig_data["content_hash"]) is None:
        raise VerificationError("signature sidecar content_hash must be 64 lowercase hexadecimal characters")
    signed_at = sig_data.get("signed_at")
    if signed_at is not None and (
        not isinstance(signed_at, str) or not signed_at or len(signed_at) > MAX_SIGNED_AT_LENGTH
    ):
        raise VerificationError("signature sidecar signed_at must be a non-empty string of at most 128 characters")
    return sig_data


def _check_key_algorithm(sig_data: dict[str, Any], key_id: str, pem: str, require_pq: bool | None) -> int:
    """Bind the sidecar algorithm to the trusted key's algorithm; return the signature length."""
    key_algorithm = _key_algorithm(pem)
    if sig_data["algorithm"] != key_algorithm:
        raise VerificationError(
            f"signature algorithm {sig_data['algorithm']!r} does not match the {key_algorithm} key "
            f"{key_id!r}; refusing (no cross-algorithm or partial verification)"
        )
    if (_require_pq_default() if require_pq is None else require_pq) and key_algorithm != HYBRID_ALGORITHM:
        raise VerificationError(
            f"post-quantum policy (VCP_HUB_REQUIRE_PQ) requires a {HYBRID_ALGORITHM} key; {key_id!r} is Ed25519-only"
        )
    return _SIGNATURE_LENGTHS[key_algorithm]


def _ref_bytes(ref: str) -> bytes:
    """Validate ``namespace/id@version`` before it enters a signed message."""
    if not isinstance(ref, str) or _REF_RE.fullmatch(ref) is None:
        raise VerificationError(f"invalid artifact ref {ref!r} for a signed message (expected namespace/id@version)")
    return ref.encode("ascii")


def artifact_message_context(ref: str) -> bytes:
    """The domain-separation prefix a v2 publisher signature signs for ``ref``.

    The publisher signs ``ARTIFACT_CONTEXT + ref + NUL + content``, so the
    signature binds the bytes to exactly one ``namespace/id@version`` and is
    never valid for an index, namespace registry, or counter-signature message.
    """
    return ARTIFACT_CONTEXT + _ref_bytes(ref) + b"\x00"


def verify_artifact_bytes(
    content: bytes,
    sig_bytes: bytes | None,
    expected_sha256: str | None = None,
    publisher_keys: dict[str, str] | None = None,
    *,
    ref: str,
    require_pq: bool | None = None,
) -> VerifiedArtifact:
    """Verify artifact ``content`` against its signature sidecar and expected hash.

    Args:
        content: Raw artifact bytes (treated as opaque data, never executed).
        sig_bytes: Raw bytes of the ``.ed25519.sig`` sidecar; ``None`` refuses.
        expected_sha256: Optional independently-sourced hash (registry entry /
            lockfile) that must also match — this is what pins content across
            the registry boundary (Threat T2).
        publisher_keys: Trusted ``{key_id: PEM}`` map for THIS artifact's
            namespace (delegated via the root-signed namespace registry).
            ``None`` verifies against the pinned root allowlist. Counter
            signatures for the ``verified`` tier are always checked with
            ``None`` — only the root issues that tier.
        ref: The ``namespace/id@version`` this content is being accepted as.
            A v2 sidecar must be bound to exactly this ref; a legacy v1
            (content-only) sidecar is accepted only for a grandfathered
            ``(ref, sha256)`` pair in ``LEGACY_UNBOUND_ARTIFACT_PINS``.

    Returns:
        VerifiedArtifact on success.

    Raises:
        VerificationError: on ANY failure. Fail closed; never partially trust.
    """
    if sig_bytes is None:
        raise VerificationError("artifact has no signature; unsigned artifacts are refused")
    if not isinstance(content, bytes):
        raise VerificationError("artifact content must be bytes")
    if expected_sha256 is not None and (
        not isinstance(expected_sha256, str) or _SHA256_RE.fullmatch(expected_sha256) is None
    ):
        raise VerificationError("expected sha256 must be 64 lowercase hexadecimal characters")

    ref_prefix = artifact_message_context(ref)
    sig_data = parse_signature_sidecar(
        sig_bytes, allowed_versions=frozenset({ARTIFACT_SIG_VERSION, LEGACY_ARTIFACT_SIG_VERSION})
    )

    content_sha256 = hashlib.sha256(content).hexdigest()
    if sig_data["content_hash"] != content_sha256:
        raise VerificationError(
            "content hash mismatch: signature sidecar signs "
            f"{sig_data['content_hash'][:12]}…, artifact bytes hash to "
            f"{content_sha256[:12]}… — content was modified after signing"
        )
    if expected_sha256 is not None and expected_sha256 != content_sha256:
        raise VerificationError(
            f"content hash mismatch: expected {expected_sha256[:12]}… "
            f"(registry entry / lockfile), artifact bytes hash to {content_sha256[:12]}…"
        )

    if sig_data["version"] == ARTIFACT_SIG_VERSION:
        if sig_data.get("ref") != ref:
            raise VerificationError(
                f"signature is bound to {sig_data.get('ref')!r}, not {ref!r}; a publisher "
                "signature is valid only for the namespace/id@version it was made for"
            )
        message = ref_prefix + content
    else:
        # Legacy v1 signed raw bytes with no ref: honour it only for the exact
        # artifacts shipped before ref binding, never for new refs or content.
        if LEGACY_UNBOUND_ARTIFACT_PINS.get(ref) != content_sha256:
            raise VerificationError(
                f"legacy content-only (v1) signature is not accepted for {ref}: it does not "
                "bind namespace/id@version, so it is honoured only for the pinned artifacts "
                f"shipped before ref binding; re-sign as a v{ARTIFACT_SIG_VERSION} sidecar"
            )
        message = content

    key_id = sig_data["key_id"]
    public_key, public_key_pem = _load_public_key(key_id, publisher_keys)
    signature_length = _check_key_algorithm(sig_data, key_id, public_key_pem, require_pq)

    try:
        signature = base64.b64decode(sig_data["signature"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise VerificationError(f"signature is not valid base64: {exc}") from exc
    if len(signature) != signature_length:
        raise VerificationError(f"{sig_data['algorithm']} signature must decode to exactly {signature_length} bytes")

    try:
        from cryptography.exceptions import InvalidSignature
    except ImportError as exc:
        raise VerificationError(
            "the 'cryptography' package is unavailable; refusing (install this checkout with the [hub] extra)"
        ) from exc
    try:
        public_key.verify(signature, message)
    except InvalidSignature as exc:
        raise VerificationError(f"{sig_data['algorithm']} signature verification FAILED for key {key_id!r}") from exc

    return VerifiedArtifact(
        key_id=key_id,
        content_sha256=content_sha256,
        signed_at=sig_data.get("signed_at"),
        public_key_pem=public_key_pem,
    )


def verify_detached(
    content: bytes,
    sig_bytes: bytes | None,
    context: bytes,
    what: str,
    publisher_keys: dict[str, str] | None = None,
    *,
    require_pq: bool | None = None,
) -> VerifiedArtifact:
    """Verify a domain-separated detached signature over ``context + content``.

    ``content_hash`` in the sidecar still names sha256(content) so humans can
    correlate it with the document; the SIGNATURE covers ``context + content``
    so signatures of different document kinds can never be replayed across
    kinds. ``publisher_keys=None`` verifies against the pinned ROOT.
    """
    if sig_bytes is None:
        raise VerificationError(f"{what} is unsigned; refusing")
    if not isinstance(content, bytes) or not isinstance(context, bytes):
        raise VerificationError(f"{what} content and context must be bytes")
    if not isinstance(what, str) or not what:
        raise VerificationError("detached signature description must be a non-empty string")
    sig_data = parse_signature_sidecar(sig_bytes)

    content_sha256 = hashlib.sha256(content).hexdigest()
    if sig_data["content_hash"] != content_sha256:
        raise VerificationError(
            f"{what} content hash mismatch: sidecar names "
            f"{sig_data['content_hash'][:12]}…, bytes hash to {content_sha256[:12]}…"
        )

    key_id = sig_data["key_id"]
    public_key, public_key_pem = _load_public_key(key_id, publisher_keys)
    signature_length = _check_key_algorithm(sig_data, key_id, public_key_pem, require_pq)

    try:
        signature = base64.b64decode(sig_data["signature"], validate=True)
    except (binascii.Error, ValueError) as exc:
        raise VerificationError(f"{what} signature is not valid base64: {exc}") from exc
    if len(signature) != signature_length:
        raise VerificationError(
            f"{what} {sig_data['algorithm']} signature must decode to exactly {signature_length} bytes"
        )

    try:
        from cryptography.exceptions import InvalidSignature
    except ImportError as exc:
        raise VerificationError(
            "the 'cryptography' package is unavailable; refusing (install this checkout with the [hub] extra)"
        ) from exc
    try:
        public_key.verify(signature, context + content)
    except InvalidSignature as exc:
        raise VerificationError(
            f"{what} signature verification FAILED for key {key_id!r} "
            "(signatures are domain-separated; a signature of one document kind "
            "is never valid for another)"
        ) from exc

    return VerifiedArtifact(
        key_id=key_id,
        content_sha256=content_sha256,
        signed_at=sig_data.get("signed_at"),
        public_key_pem=public_key_pem,
    )


def countersign_message_context(ref: str) -> bytes:
    """The domain-separation prefix a counter-signature signs for ``ref``.

    Binding the REF (``namespace/id@version``) into the signed message means a
    counter-signature cannot be replayed onto the same bytes republished under
    a different namespace, id, or version.
    """
    if not isinstance(ref, str) or _REF_RE.fullmatch(ref) is None:
        raise VerificationError("counter-signature ref must be canonical namespace/id@MAJOR.MINOR.PATCH")
    return COUNTERSIGN_CONTEXT + ref.encode("ascii") + b"\x00"


def verify_countersignature(
    content: bytes,
    countersig_bytes: bytes | None,
    ref: str,
    *,
    require_pq: bool | None = None,
) -> VerifiedArtifact:
    """Verify a `verified`-tier counter-signature against the PINNED ROOT only.

    The signature covers ``COUNTERSIGN_CONTEXT + ref + NUL + content`` — bound
    to both the exact bytes AND the exact ``namespace/id@version``. Community
    keys are never accepted here: only the root issues the verified tier.
    """
    if countersig_bytes is None:
        raise VerificationError("trust tier 'verified' requires a counter-signature sidecar; none found")
    return verify_detached(
        content,
        countersig_bytes,
        context=countersign_message_context(ref),
        what=f"counter-signature for {ref}",
        publisher_keys=None,  # ROOT only
        require_pq=require_pq,
    )
