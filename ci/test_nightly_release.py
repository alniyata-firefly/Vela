#!/usr/bin/env python3
"""Unit tests for ci/nightly_release.py gating and in-place prerelease updates."""
from __future__ import annotations

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from nightly_release import build_release_notes, decide_nightly_build, publish_nightly


class FakeGitHubApi:
    def __init__(self, releases=None, comparisons=None, assets=None):
        self.repo = "example/Vela"
        self.releases = list(releases or [])
        self.comparisons = dict(comparisons or {})
        self.assets = list(assets or [])
        self.deleted_assets = []
        self.uploaded_assets = []
        self.updated_refs = []
        self.created_releases = []
        self.updated_releases = []

    def list_releases(self):
        return list(self.releases)

    def compare(self, base, head):
        return self.comparisons.get((base, head))

    def create_release(self, payload):
        created = {
            "id": 900,
            "upload_url": "https://uploads.example/releases/900/assets{?name,label}",
            "html_url": "https://github.com/example/Vela/releases/tag/nightly",
            **payload,
        }
        self.created_releases.append(payload)
        self.releases.append(created)
        return created

    def update_release(self, release_id, payload):
        self.updated_releases.append((release_id, payload))
        return {"id": release_id, "html_url": "https://github.com/example/Vela/releases/tag/nightly", **payload}

    def list_release_assets(self, release_id):
        return list(self.assets)

    def delete_release_asset(self, asset_id):
        self.deleted_assets.append(asset_id)

    def upload_release_asset(self, upload_url_template, asset_path):
        self.uploaded_assets.append(asset_path.name)

    def upsert_tag_ref(self, tag, sha):
        self.updated_refs.append((tag, sha))


class NightlyReleaseTests(unittest.TestCase):
    def test_skips_when_nightly_already_matches_sha(self):
        sha = "a" * 40
        api = FakeGitHubApi(
            releases=[{"tag_name": "nightly", "draft": False, "body": f"Commit: [{sha}]"}],
            comparisons={("nightly", sha): {"status": "identical"}},
        )
        should_build, reason = decide_nightly_build(api, sha)
        self.assertFalse(should_build)
        self.assertIn("already publishes", reason)

    def test_skips_when_main_matches_latest_published_version_release(self):
        sha = "b" * 40
        api = FakeGitHubApi(
            releases=[{"tag_name": "v3.1.0", "draft": False, "published_at": "2027-01-02T00:00:00Z"}],
            comparisons={("v3.1.0", sha): {"status": "identical"}},
        )
        should_build, reason = decide_nightly_build(api, sha)
        self.assertFalse(should_build)
        self.assertIn("v3.1.0", reason)

    def test_builds_when_main_has_new_commits_ahead_of_nightly_and_release(self):
        sha = "c" * 40
        api = FakeGitHubApi(
            releases=[
                {"tag_name": "v3.1.0", "draft": False, "published_at": "2027-01-02T00:00:00Z"},
                {"tag_name": "nightly", "draft": False, "body": "Commit: [old]"},
            ],
            comparisons={
                ("nightly", sha): {"status": "ahead"},
                ("v3.1.0", sha): {"status": "ahead"},
            },
        )
        should_build, _ = decide_nightly_build(api, sha)
        self.assertTrue(should_build)

    def test_manual_force_overrides_skip_checks(self):
        sha = "d" * 40
        api = FakeGitHubApi(
            releases=[{"tag_name": "v3.1.0", "draft": False, "published_at": "2027-01-02T00:00:00Z"}],
            comparisons={("v3.1.0", sha): {"status": "identical"}},
        )
        should_build, _ = decide_nightly_build(api, sha, force_manual=True)
        self.assertTrue(should_build)

    def test_publish_replaces_existing_assets_and_prunes_retired_ones(self):
        sha = "e" * 40
        api = FakeGitHubApi(
            releases=[
                {"tag_name": "v3.1.0", "draft": False, "published_at": "2027-01-02T00:00:00Z", "html_url": "https://github.com/example/Vela/releases/tag/v3.1.0"},
                {"id": 42, "tag_name": "nightly", "draft": False, "upload_url": "https://uploads.example/42{?name}"},
            ],
            comparisons={
                ("v3.1.0", sha): {
                    "status": "ahead",
                    "commits": [
                        {"sha": sha, "html_url": f"https://github.com/example/Vela/commit/{sha}", "commit": {"message": "feat: test commit", "committer": {"date": "2027-01-02T03:00:00Z"}}}
                    ],
                }
            },
            assets=[
                {"id": 1, "name": "vela-linux-x86_64.tar.gz"},
                {"id": 2, "name": "retired-platform.zip"},
            ],
        )
        with tempfile.TemporaryDirectory() as tmp:
            assets_dir = Path(tmp)
            (assets_dir / "vela-linux-x86_64.tar.gz").write_bytes(b"new-linux")
            (assets_dir / "SHA256SUMS").write_text("abc  vela-linux-x86_64.tar.gz\n", encoding="utf-8")
            url = publish_nightly(api, sha, assets_dir, "https://github.com/example/Vela/actions/runs/1")
        self.assertEqual(url, "https://github.com/example/Vela/releases/tag/nightly")
        self.assertEqual(api.deleted_assets, [1, 2])
        self.assertEqual(api.uploaded_assets, ["SHA256SUMS", "vela-linux-x86_64.tar.gz"])
        self.assertEqual(api.updated_refs, [("nightly", sha)])
        self.assertEqual(len(api.updated_releases), 1)
        rel_id, payload = api.updated_releases[0]
        self.assertEqual(rel_id, 42)
        self.assertTrue(payload["prerelease"])
        self.assertFalse(payload["draft"])
        self.assertEqual(payload["make_latest"], "false")
        self.assertIn(f"Commit: [{sha}]", payload["body"])

    def test_release_notes_format_includes_baseline_and_sha(self):
        sha = "f" * 40
        notes = build_release_notes(
            "example/Vela",
            sha,
            {"tag_name": "v3.1.0", "html_url": "https://github.com/example/Vela/releases/tag/v3.1.0"},
            [],
            None,
        )
        self.assertIn(f"Commit: [{sha}]", notes)
        self.assertIn("## Changes since [v3.1.0]", notes)


if __name__ == "__main__":
    unittest.main()
