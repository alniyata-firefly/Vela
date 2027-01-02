#!/usr/bin/env python3
"""Gate and publish the fixed `nightly` prerelease from Vela's unified packages.yml.

Uses only the Python standard library so GitHub Actions requires no extra third-party
scripting actions. Never prints or embeds credentials.
"""
from __future__ import annotations

import argparse
import json
import mimetypes
import os
from pathlib import Path
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request

SEMVER_TAG_RE = re.compile(r"^v\d+\.\d+\.\d+(?:[-+].*)?$")


class GitHubApi:
    def __init__(self, repo: str, token: str) -> None:
        self.repo = repo
        self.token = token
        self.api_base = f"https://api.github.com/repos/{repo}"

    def _headers(self, content_type: str | None = None) -> dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "vela-nightly-release",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        if content_type:
            headers["Content-Type"] = content_type
        return headers

    def request(
        self,
        method: str,
        url: str,
        *,
        body: bytes | dict | None = None,
        content_type: str | None = None,
        allow_404: bool = False,
    ) -> dict | list | None:
        data: bytes | None = None
        if isinstance(body, dict):
            data = json.dumps(body).encode("utf-8")
            content_type = content_type or "application/json"
        elif isinstance(body, bytes):
            data = body
        req = urllib.request.Request(
            url,
            data=data,
            headers=self._headers(content_type),
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                raw = resp.read()
                if not raw:
                    return None
                return json.loads(raw.decode("utf-8"))
        except urllib.error.HTTPError as err:
            if allow_404 and err.code == 404:
                return None
            detail = ""
            try:
                detail = err.read().decode("utf-8", errors="replace")[:400]
            except OSError:
                pass
            raise RuntimeError(f"GitHub API {method} {url} failed ({err.code}): {detail}") from None

    def list_releases(self) -> list[dict]:
        releases: list[dict] = []
        for page in range(1, 11):
            batch = self.request(
                "GET",
                f"{self.api_base}/releases?per_page=100&page={page}",
            )
            if not isinstance(batch, list) or not batch:
                break
            releases.extend(batch)
            if len(batch) < 100:
                break
        return releases

    def compare(self, base: str, head: str) -> dict | None:
        q_base = urllib.parse.quote(base, safe="")
        q_head = urllib.parse.quote(head, safe="")
        res = self.request(
            "GET",
            f"{self.api_base}/compare/{q_base}...{q_head}?per_page=100",
            allow_404=True,
        )
        return res if isinstance(res, dict) else None

    def get_ref(self, ref: str) -> dict | None:
        res = self.request("GET", f"{self.api_base}/git/ref/{ref}", allow_404=True)
        return res if isinstance(res, dict) else None

    def upsert_tag_ref(self, tag: str, sha: str) -> None:
        existing = self.get_ref(f"tags/{tag}")
        if existing is not None:
            self.request(
                "PATCH",
                f"{self.api_base}/git/refs/tags/{tag}",
                body={"sha": sha, "force": True},
            )
        else:
            self.request(
                "POST",
                f"{self.api_base}/git/refs",
                body={"ref": f"refs/tags/{tag}", "sha": sha},
            )

    def create_release(self, payload: dict) -> dict:
        res = self.request("POST", f"{self.api_base}/releases", body=payload)
        if not isinstance(res, dict):
            raise RuntimeError("unexpected empty response creating release")
        return res

    def update_release(self, release_id: int, payload: dict) -> dict:
        res = self.request("PATCH", f"{self.api_base}/releases/{release_id}", body=payload)
        if not isinstance(res, dict):
            raise RuntimeError("unexpected empty response updating release")
        return res

    def list_release_assets(self, release_id: int) -> list[dict]:
        res = self.request("GET", f"{self.api_base}/releases/{release_id}/assets?per_page=100")
        return res if isinstance(res, list) else []

    def delete_release_asset(self, asset_id: int) -> None:
        self.request("DELETE", f"{self.api_base}/releases/assets/{asset_id}")

    def upload_release_asset(self, upload_url_template: str, asset_path: Path) -> None:
        base_url = upload_url_template.split("{", 1)[0]
        query = urllib.parse.urlencode({"name": asset_path.name})
        ctype = mimetypes.guess_type(asset_path.name)[0] or "application/octet-stream"
        self.request(
            "POST",
            f"{base_url}?{query}",
            body=asset_path.read_bytes(),
            content_type=ctype,
        )


def latest_semver_release(releases: list[dict]) -> dict | None:
    published = [
        rel
        for rel in releases
        if not rel.get("draft") and SEMVER_TAG_RE.match(str(rel.get("tag_name") or ""))
    ]
    if not published:
        return None
    published.sort(key=lambda rel: str(rel.get("published_at") or rel.get("created_at") or ""), reverse=True)
    return published[0]


def decide_nightly_build(
    api: GitHubApi,
    sha: str,
    *,
    force_manual: bool = False,
) -> tuple[bool, str]:
    releases = api.list_releases()
    nightly = next((rel for rel in releases if rel.get("tag_name") == "nightly"), None)
    if nightly and not nightly.get("draft"):
        cmp_nightly = api.compare("nightly", sha)
        if cmp_nightly is not None:
            status = cmp_nightly.get("status")
            if status in {"behind", "diverged"} and not force_manual:
                return False, f"nightly is already newer or diverged ({status}); skipping {sha[:8]}"
            if (
                status == "identical"
                and f"Commit: [{sha}]" in str(nightly.get("body") or "")
                and not force_manual
            ):
                return False, f"nightly already publishes commit {sha[:8]}; skipping duplicate build"

    baseline = latest_semver_release(releases)
    if baseline and not force_manual:
        tag = str(baseline["tag_name"])
        cmp_release = api.compare(tag, sha)
        if cmp_release is not None and cmp_release.get("status") == "identical":
            return False, f"main ({sha[:8]}) has no new commits since published release {tag}; skipping nightly"

    return True, f"main ({sha[:8]}) has unpublished commits; proceeding with nightly build"


def build_release_notes(
    repo: str,
    sha: str,
    baseline: dict | None,
    commits: list[dict],
    run_url: str | None,
) -> str:
    repo_url = f"https://github.com/{repo}"
    lines = [
        "# Vela Nightly",
        "",
        "Automated development build from `main`. This fixed prerelease is updated in place only when `main` has new commits.",
        "",
        f"Commit: [{sha}]({repo_url}/commit/{sha})",
    ]
    if run_url:
        lines.append(f"Workflow: [Build packages]({run_url})")
    lines.append("")
    if baseline:
        tag = baseline["tag_name"]
        b_url = baseline.get("html_url") or f"{repo_url}/releases/tag/{tag}"
        lines.append(f"## Changes since [{tag}]({b_url})")
        lines.append("")
        ordered = sorted(
            commits,
            key=lambda c: str(((c.get("commit") or {}).get("committer") or {}).get("date") or ""),
            reverse=True,
        )
        if ordered:
            for item in ordered[:50]:
                c_sha = str(item.get("sha") or "")
                c_url = item.get("html_url") or f"{repo_url}/commit/{c_sha}"
                commit_obj = item.get("commit") or {}
                date = str(((commit_obj.get("committer") or {}).get("date") or ""))[:10]
                subject = str(commit_obj.get("message") or "").splitlines()[0]
                lines.append(f"- {date} — {subject} ([{c_sha[:7]}]({c_url}))")
        else:
            lines.append("No changes recorded since baseline tag.")
        lines.append("")
        lines.append(f"[Full changelog]({repo_url}/compare/{tag}...{sha})")
        lines.append("")
    return "\n".join(lines)


def publish_nightly(api: GitHubApi, sha: str, assets_dir: Path, run_url: str | None) -> str:
    files = sorted(p for p in assets_dir.iterdir() if p.is_file() and not p.is_symlink())
    if not files:
        raise RuntimeError(f"no release assets found in {assets_dir}")

    releases = api.list_releases()
    baseline = latest_semver_release(releases)
    commits: list[dict] = []
    if baseline:
        cmp_res = api.compare(str(baseline["tag_name"]), sha)
        if cmp_res and isinstance(cmp_res.get("commits"), list):
            commits = cmp_res["commits"]
    body = build_release_notes(api.repo, sha, baseline, commits, run_url)

    release = next((rel for rel in releases if rel.get("tag_name") == "nightly"), None)
    if release is None:
        release = api.create_release(
            {
                "tag_name": "nightly",
                "target_commitish": sha,
                "name": "Vela Nightly",
                "body": body,
                "draft": True,
                "prerelease": True,
                "make_latest": "false",
            }
        )

    release_id = int(release["id"])
    upload_url = str(release["upload_url"])
    previous_assets = api.list_release_assets(release_id)
    new_names = {p.name for p in files}

    for asset_path in files:
        for old in previous_assets:
            if old.get("name") == asset_path.name:
                api.delete_release_asset(int(old["id"]))
        api.upload_release_asset(upload_url, asset_path)

    for old in previous_assets:
        if old.get("name") not in new_names:
            api.delete_release_asset(int(old["id"]))

    api.upsert_tag_ref("nightly", sha)
    updated = api.update_release(
        release_id,
        {
            "tag_name": "nightly",
            "target_commitish": sha,
            "name": "Vela Nightly",
            "body": body,
            "draft": False,
            "prerelease": True,
            "make_latest": "false",
        },
    )
    return str(updated.get("html_url") or f"https://github.com/{api.repo}/releases/tag/nightly")


def current_head_sha() -> str:
    env_sha = os.environ.get("GITHUB_SHA", "").strip()
    if env_sha:
        return env_sha
    return subprocess.check_output(
        ["git", "rev-parse", "HEAD"],
        cwd=Path(__file__).resolve().parents[1],
        text=True,
    ).strip()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    check_p = sub.add_parser("check", help="Check whether nightly should build for current main SHA")
    check_p.add_argument("--force", action="store_true", help="Force build even if already published")

    pub_p = sub.add_parser("publish", help="Update the fixed nightly prerelease with verified assets")
    pub_p.add_argument("--assets", type=Path, required=True, help="Directory of verified release assets")

    args = parser.parse_args()
    repo = os.environ["GITHUB_REPOSITORY"]
    token = os.environ.get("GITHUB_TOKEN", "")
    sha = current_head_sha()
    api = GitHubApi(repo, token)

    if args.command == "check":
        should_build, reason = decide_nightly_build(api, sha, force_manual=args.force)
        print(reason)
        out_path = os.environ.get("GITHUB_OUTPUT")
        if out_path:
            with Path(out_path).open("a", encoding="utf-8") as stream:
                stream.write(f"should_build={'true' if should_build else 'false'}\n")
        summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary_path:
            with Path(summary_path).open("a", encoding="utf-8") as stream:
                stream.write(f"Nightly gate: {reason}\n\n")
        return 0

    run_id = os.environ.get("GITHUB_RUN_ID", "").strip()
    server_url = os.environ.get("GITHUB_SERVER_URL", "https://github.com").rstrip("/")
    run_url = f"{server_url}/{repo}/actions/runs/{run_id}" if run_id else None
    url = publish_nightly(api, sha, args.assets.resolve(), run_url)
    print(f"Updated nightly prerelease at {sha[:8]}: {url}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
