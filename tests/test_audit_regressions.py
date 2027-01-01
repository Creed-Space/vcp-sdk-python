"""Regression tests for security, parser conformance, and cryptographic audit fixes."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest
from conftest import (
    COMMUNITY_KEY_ID,
    TEST_KEY_ID,
    TEST_REF,
    artifact_text,
    make_countersig,
    make_detached_sidecar,
    make_registry_doc,
    make_sidecar,
    public_pem,
)
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from vcp import _ops
from vcp._schwartz_classifier import (
    MAX_EXISTING_VALUES,
    MAX_PRINCIPLE_LENGTH,
    MAX_PRINCIPLE_TYPE_LENGTH,
    VALUE_DATA,
    classify_principle,
)
from vcp.csm1 import CSM1Code, Persona, Scope
from vcp.hub import cli as hub_cli
from vcp.hub.errors import HubError, VerificationError
from vcp.hub.keys import PINNED_PUBLISHER_KEYS
from vcp.hub.lint import build_index, lint_hub_tree, write_index
from vcp.hub.namespace_registry import FOUNDER_NAMESPACE, parse_namespace_registry
from vcp.hub.publish import build_entry, publish
from vcp.hub.registry import MAX_FETCH_BYTES
from vcp.hub.verify import (
    ARTIFACT_SIG_VERSION,
    HYBRID_ALGORITHM,
    HYBRID_KEY_PREFIX,
    NS_REGISTRY_CONTEXT,
    artifact_message_context,
    countersign_message_context,
    verify_countersignature,
)
from vcp.protocol_cli import ProtocolError, _read_json_document
from vcp.token import Token, uri_to_canonical

# --- 1. Schwartz classifier bounds & unigram keyword hygiene -----------------


def test_schwartz_unigram_keywords_contain_no_unreachable_multiword_phrases() -> None:
    for value_name, data in VALUE_DATA.items():
        keywords = data["keywords"]
        assert isinstance(keywords, set)
        for kw in keywords:
            assert " " not in kw, f"{value_name} unigram keyword {kw!r} contains whitespace"


@pytest.mark.parametrize(
    ("text", "principle_type"),
    [
        (None, "never"),  # type: ignore[arg-type]
        (123, "never"),  # type: ignore[arg-type]
        ("x" * (MAX_PRINCIPLE_LENGTH + 1), "never"),
        ("Never harm", ""),
        ("Never harm", None),  # type: ignore[arg-type]
        ("Never harm", "x" * (MAX_PRINCIPLE_TYPE_LENGTH + 1)),
        ("Never harm", "never\noverride"),
    ],
)
def test_classify_principle_enforces_input_bounds(text: str, principle_type: str) -> None:
    with pytest.raises(ValueError):
        classify_principle(text, principle_type)
    op_res = _ops.classify_principle_op(text, principle_type)
    assert "error" in op_res


@pytest.mark.parametrize("bad_existing", [{}, False, "", 0, ["power"] * (MAX_EXISTING_VALUES + 1)])
def test_classify_principle_op_rejects_falsy_non_lists_and_oversized_existing_values(bad_existing) -> None:
    res = _ops.classify_principle_op("Aim for kindness in all responses", existing_values=bad_existing)
    assert "error" in res
    assert "tensions" not in res


def test_classify_principle_op_deduplicates_case_insensitive_existing_values() -> None:
    res = _ops.classify_principle_op(
        "Aim for kindness in all responses",
        principle_type="aim_for",
        existing_values=["power", "POWER", "Power"],
    )
    assert len(res["tensions"]) == 1


# --- 2. VCP URI parser canonicalization smuggling guards ---------------------


@pytest.mark.parametrize(
    "uri",
    [
        "vcp://family.safe.guide\n",
        "creed://creed.space/family.safe.guide\n",
        "creed://creed.space/family . safe . guide",
        "creed://creed.space/family\tsafe\tguide",
        "creed://creed.space/family.safe.guide@",
        "vcp://family.safe.guide@",
        "creed://creed.space/family@1.0.0/safe/guide@2.0.0",
        "creed://creed.space//family/safe/guide",
        "creed://creed.space/family//safe/guide",
        "creed://creed.space/family/safe/guide/",
        "creed://creed.space/.family.safe.guide",
        "creed://creed.space/family.safe.guide.",
        "creed://creed.space/family./safe/guide",
        "creed://creed.space/family/.safe/guide",
        "vcp://family..safe.guide",
        "vcp://.family.safe.guide",
        "vcp://family.safe.guide.",
    ],
)
def test_uri_to_canonical_and_token_parse_reject_malformed_uris(uri: str) -> None:
    with pytest.raises(ValueError):
        uri_to_canonical(uri)
    with pytest.raises(ValueError):
        Token.parse(uri)


# --- 3. CSM1 COMPACT namespace & token round-trip invariants -----------------


def test_csm1_to_compact_rejects_non_csm1_namespaces_conflicting_namespaces_and_uris() -> None:
    code = CSM1Code.parse("Z4+P+W:SEC")
    with pytest.raises(ValueError, match="1-8 uppercase letters"):
        code.to_compact("secure.privacy.guardian:SEC01")
    with pytest.raises(ValueError, match="1-8 uppercase letters"):
        code.to_compact("secure.privacy.guardian:CORPORATE")
    with pytest.raises(ValueError, match="conflicts"):
        code.to_compact("secure.privacy.guardian:OTHER")
    with pytest.raises(ValueError, match="URI"):
        code.to_compact("creed://creed.space/secure.privacy.guardian")


def test_csm1_compact_round_trips_matching_namespace_and_custom_persona() -> None:
    sentinel = CSM1Code.parse("Z4+P+W:SEC")
    compact = sentinel.to_compact("secure.privacy.guardian@1.0.0:SEC")
    parsed = CSM1Code.parse(compact)
    assert parsed.namespace == "SEC"
    assert parsed.token == "secure.privacy.guardian@1.0.0:SEC"

    custom = CSM1Code.parse("C3+O+W:ACME")
    custom_compact = custom.to_compact("company.acme.legal")
    parsed_custom = CSM1Code.parse(custom_compact)
    assert parsed_custom.persona is Persona.CUSTOM
    assert parsed_custom.token == "company.acme.legal"


def test_csm1_direct_token_construction_enforces_compact_invariants() -> None:
    code = CSM1Code(Persona.SENTINEL, 4, [Scope.PRIVACY], token="secure.privacy.guardian@01.02.03:SEC")
    assert code.token == "secure.privacy.guardian@1.2.3:SEC"
    assert code.namespace == "SEC"

    with pytest.raises(ValueError, match="conflicts"):
        CSM1Code(Persona.SENTINEL, 4, [Scope.PRIVACY], namespace="OTHER", token="secure.privacy.guardian:SEC")
    with pytest.raises(ValueError, match="1-8 uppercase letters"):
        CSM1Code(Persona.SENTINEL, 4, [Scope.PRIVACY], token="secure.privacy.guardian:SEC01")
    with pytest.raises(ValueError):
        CSM1Code(Persona.SENTINEL, 4, [Scope.PRIVACY], token="vcp://secure.privacy.guardian")


# --- 4. PQ Hybrid provenance in publish & countersignature require_pq --------


def test_publish_records_hybrid_signature_scheme_and_require_pq_countersignature(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    pinned_test_key: str,
    test_private_key: Ed25519PrivateKey,
) -> None:
    mldsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")

    ed = Ed25519PrivateKey.generate()
    ml = mldsa.MLDSA65PrivateKey.from_seed_bytes(b"\x24" * 32)
    raw_pub = ed.public_key().public_bytes_raw() + ml.public_key().public_bytes_raw()
    hybrid_pin = HYBRID_KEY_PREFIX + base64.b64encode(raw_pub).decode("ascii")
    hybrid_key_id = "root-hybrid-signer"
    monkeypatch.setitem(PINNED_PUBLISHER_KEYS, hybrid_key_id, hybrid_pin)

    art_id = "hybrid_published"
    ref = f"creed-space/{art_id}@1.0.0"
    source = tmp_path / "src"
    source.mkdir()
    md = source / f"{art_id}.md"
    content = artifact_text(art_id).encode("utf-8")
    md.write_bytes(content)

    msg = artifact_message_context(ref) + content
    sig_raw = ed.sign(msg) + ml.sign(msg)
    sidecar = json.dumps(
        {
            "version": ARTIFACT_SIG_VERSION,
            "algorithm": HYBRID_ALGORITHM,
            "key_id": hybrid_key_id,
            "content_hash": hashlib.sha256(content).hexdigest(),
            "ref": ref,
            "signature": base64.b64encode(sig_raw).decode("ascii"),
        }
    ).encode("utf-8")
    md.with_suffix(".md.ed25519.sig").write_bytes(sidecar)

    entry = build_entry(md)
    assert entry["distribution"]["signatures"] == {"ed25519+mldsa65": hybrid_key_id}

    hub = tmp_path / "hub"
    assert publish(md, hub) == ref
    assert lint_hub_tree(hub, require_signed_index=False).ok
    built_index, report = build_index(hub)
    assert report.ok
    assert built_index["artifacts"][f"creed-space/{art_id}"]["versions"]["1.0.0"]["signatures"] == [
        "ed25519+mldsa65"
    ]

    # verify_countersignature forwards require_pq
    classic_csig = make_countersig(content, test_private_key, ref=TEST_REF)
    with pytest.raises(VerificationError, match="post-quantum policy"):
        verify_countersignature(content, classic_csig, TEST_REF, require_pq=True)

    csig_msg = countersign_message_context(TEST_REF) + content
    hybrid_csig = json.dumps(
        {
            "version": 1,
            "algorithm": HYBRID_ALGORITHM,
            "key_id": hybrid_key_id,
            "content_hash": hashlib.sha256(content).hexdigest(),
            "signature": base64.b64encode(ed.sign(csig_msg) + ml.sign(csig_msg)).decode("ascii"),
        }
    ).encode("utf-8")
    assert verify_countersignature(content, hybrid_csig, TEST_REF, require_pq=True).key_id == hybrid_key_id


# --- 5. Key-material root collision & key validation in namespace registry ---


def _rewrap_pem(pem: str) -> str:
    lines = [line.strip() for line in pem.strip().splitlines()]
    b64_body = "".join(lines[1:-1])
    rewrapped = "\r\n".join([lines[0], b64_body[:20], b64_body[20:], lines[-1]]) + "\r\n"
    assert rewrapped.strip() != pem.strip()
    return rewrapped


def test_namespace_registry_detects_rewrapped_root_pem_and_embedded_root_hybrid_half(
    test_private_key: Ed25519PrivateKey,
    pinned_test_key: str,
) -> None:
    rewrapped_root = _rewrap_pem(public_pem(test_private_key))
    doc = make_registry_doc(
        {
            FOUNDER_NAMESPACE: {TEST_KEY_ID: public_pem(test_private_key)},
            "acme-org": {COMMUNITY_KEY_ID: rewrapped_root},
        }
    )
    sig = make_detached_sidecar(doc, test_private_key, NS_REGISTRY_CONTEXT)
    with pytest.raises(VerificationError, match="collides with a pinned ROOT"):
        parse_namespace_registry(doc, sig)

    # Community hybrid key embedding the root 32-byte Ed25519 half must also fail
    root_ed_raw = test_private_key.public_key().public_bytes_raw()
    fake_hybrid = HYBRID_KEY_PREFIX + base64.b64encode(root_ed_raw + (b"\x11" * 1952)).decode("ascii")
    doc_hybrid = make_registry_doc(
        {
            FOUNDER_NAMESPACE: {TEST_KEY_ID: public_pem(test_private_key)},
            "acme-org": {COMMUNITY_KEY_ID: fake_hybrid},
        }
    )
    sig_hybrid = make_detached_sidecar(doc_hybrid, test_private_key, NS_REGISTRY_CONTEXT)
    with pytest.raises(VerificationError, match="collides with a pinned ROOT"):
        parse_namespace_registry(doc_hybrid, sig_hybrid)


def test_namespace_registry_rejects_non_ed25519_pem_and_truncated_hybrid_keys(
    test_private_key: Ed25519PrivateKey,
    pinned_test_key: str,
) -> None:
    ec_pem = (
        ec.generate_private_key(ec.SECP256R1())
        .public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode("ascii")
    )
    doc_ec = make_registry_doc(
        {
            FOUNDER_NAMESPACE: {TEST_KEY_ID: public_pem(test_private_key)},
            "acme-org": {COMMUNITY_KEY_ID: ec_pem},
        }
    )
    with pytest.raises(VerificationError, match="not an Ed25519"):
        parse_namespace_registry(doc_ec, make_detached_sidecar(doc_ec, test_private_key, NS_REGISTRY_CONTEXT))

    bad_hybrid = HYBRID_KEY_PREFIX + base64.b64encode(b"too-short").decode("ascii")
    doc_short = make_registry_doc(
        {
            FOUNDER_NAMESPACE: {TEST_KEY_ID: public_pem(test_private_key)},
            "acme-org": {COMMUNITY_KEY_ID: bad_hybrid},
        }
    )
    with pytest.raises(VerificationError, match="1984 bytes"):
        parse_namespace_registry(doc_short, make_detached_sidecar(doc_short, test_private_key, NS_REGISTRY_CONTEXT))


# --- 6. Symlink & size-cap guards across index builder, publish, and CLI -----


def test_build_and_write_index_refuse_symlinked_or_oversized_existing_index(make_hub, tmp_path: Path) -> None:
    hub = make_hub()
    index_path = hub / "index.json"
    outside = tmp_path / "outside-index.json"
    outside.write_bytes(index_path.read_bytes())
    index_path.unlink()
    index_path.symlink_to(outside)

    with pytest.raises(VerificationError, match="symbolic link"):
        build_index(hub)
    with pytest.raises(VerificationError, match="symbolic link"):
        write_index(hub)

    index_path.unlink()
    with index_path.open("wb") as handle:
        handle.truncate(MAX_FETCH_BYTES + 1)
    with pytest.raises(VerificationError, match="size cap"):
        build_index(hub)


def test_publish_and_cli_readers_reject_symbolic_links(
    tmp_path: Path,
    test_private_key: Ed25519PrivateKey,
    pinned_test_key: str,
) -> None:
    real_json = tmp_path / "real.json"
    real_json.write_text('{"id": "x"}', encoding="utf-8")
    link_json = tmp_path / "link.json"
    link_json.symlink_to(real_json)

    with pytest.raises(HubError, match="symbolic link"):
        hub_cli._read_base_entry(str(link_json))
    with pytest.raises(ProtocolError, match="symbolic link"):
        _read_json_document(str(link_json))

    real_md = tmp_path / "anti_gaslighting.md"
    content = artifact_text("anti_gaslighting").encode("utf-8")
    real_md.write_bytes(content)
    real_sig = tmp_path / "anti_gaslighting.md.ed25519.sig"
    real_sig.write_bytes(make_sidecar(content, test_private_key, ref="creed-space/anti_gaslighting@1.0.0"))

    sub = tmp_path / "links"
    sub.mkdir()
    md_link = sub / "anti_gaslighting.md"
    md_link.symlink_to(real_md)
    (sub / "anti_gaslighting.md.ed25519.sig").write_bytes(real_sig.read_bytes())

    with pytest.raises(HubError, match="symbolic link"):
        build_entry(md_link)
