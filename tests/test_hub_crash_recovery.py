"""Recovery from a publish or install process killed mid-commit.

A killed process skips every ``finally`` block, so these tests recreate the
directories such a process leaves behind and check that the next run clears or
restores them instead of failing on them for ever.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from conftest import artifact_text, make_sidecar

from vcp.hub.install import install, verify_tree
from vcp.hub.lint import lint_hub_tree
from vcp.hub.publish import publish
from vcp.hub.registry import RegistryClient

ARTIFACT_ID = "anti_gaslighting"
REF = f"creed-space/{ARTIFACT_ID}@1.0.0"


@pytest.fixture
def signed_artifact(tmp_path, test_private_key, pinned_test_key):
    source = tmp_path / "source"
    source.mkdir()
    md_path = source / f"{ARTIFACT_ID}.md"

    def _write(version: str) -> Path:
        content = artifact_text(ARTIFACT_ID, version).encode("utf-8")
        md_path.write_bytes(content)
        md_path.with_suffix(".md.ed25519.sig").write_bytes(
            make_sidecar(content, test_private_key, ref=f"creed-space/{ARTIFACT_ID}@{version}")
        )
        return md_path

    _write("1.0.0")
    return md_path, _write


def test_killed_publish_staging_dir_fails_lint(signed_artifact, tmp_path):
    """The audit's claim: a leftover staging dir makes the tree fail lint."""
    md_path, _ = signed_artifact
    hub_root = tmp_path / "hub"
    publish(md_path, hub_root)
    id_dir = hub_root / "namespaces" / "creed-space" / ARTIFACT_ID
    (id_dir / ".1.0.1.staging-abc123").mkdir()

    report = lint_hub_tree(hub_root, require_signed_index=False)

    assert any("invalid version directory name" in p for p in report.problems)


def test_publish_clears_a_staging_dir_left_by_a_killed_publish(signed_artifact, tmp_path):
    md_path, rewrite = signed_artifact
    hub_root = tmp_path / "hub"
    publish(md_path, hub_root)
    id_dir = hub_root / "namespaces" / "creed-space" / ARTIFACT_ID
    orphan = id_dir / ".1.0.1.staging-abc123"
    orphan.mkdir()
    (orphan / "partial.md").write_text("half written", encoding="utf-8")

    ref = publish(rewrite("1.0.1"), hub_root)

    assert ref == f"creed-space/{ARTIFACT_ID}@1.0.1"
    assert not orphan.exists()
    assert lint_hub_tree(hub_root, require_signed_index=False).ok


def test_publish_does_not_follow_a_symlinked_staging_name(signed_artifact, tmp_path):
    md_path, rewrite = signed_artifact
    hub_root = tmp_path / "hub"
    publish(md_path, hub_root)
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep.txt").write_text("keep", encoding="utf-8")
    link = hub_root / "namespaces" / "creed-space" / ARTIFACT_ID / ".1.0.1.staging-abc123"
    link.symlink_to(outside, target_is_directory=True)

    with pytest.raises(Exception):
        publish(rewrite("1.0.1"), hub_root)

    assert (outside / "keep.txt").is_file()


@pytest.fixture
def hub(make_hub):
    return make_hub()


def test_install_restores_a_backup_left_by_a_killed_reinstall(hub, tmp_path):
    target = tmp_path / "artifacts"
    install("creed-space/anti_gaslighting", target, RegistryClient(str(hub)))
    parent = target / "creed-space" / ARTIFACT_ID
    dest = parent / "1.0.0"
    # A reinstall killed between moving dest aside and moving staging in.
    backup = parent / ".1.0.0.backup-deadbeef"
    dest.rename(backup)

    install("creed-space/anti_gaslighting", target, RegistryClient(str(hub)))

    assert dest.is_dir()
    assert not any(p.name.startswith(".1.0.0.backup-") for p in parent.iterdir())
    assert verify_tree(target) == [REF]


def test_install_removes_a_backup_orphaned_after_the_swap(hub, tmp_path):
    target = tmp_path / "artifacts"
    install("creed-space/anti_gaslighting", target, RegistryClient(str(hub)))
    parent = target / "creed-space" / ARTIFACT_ID
    orphan = parent / ".1.0.0.backup-deadbeef"
    orphan.mkdir()

    install("creed-space/anti_gaslighting", target, RegistryClient(str(hub)))

    assert not orphan.exists()
    lock = json.loads((target / "vcp.lock").read_text())
    assert lock["artifacts"]["creed-space/anti_gaslighting"]["version"] == "1.0.0"


def test_install_removes_a_staging_dir_left_by_a_killed_install(hub, tmp_path):
    target = tmp_path / "artifacts"
    install("creed-space/anti_gaslighting", target, RegistryClient(str(hub)))
    parent = target / "creed-space" / ARTIFACT_ID
    orphan = parent / ".1.0.0.staging-abc123"
    orphan.mkdir()
    (orphan / "partial.md").write_text("half written", encoding="utf-8")

    install("creed-space/anti_gaslighting", target, RegistryClient(str(hub)))

    assert not orphan.exists()
    assert verify_tree(target) == [REF]
