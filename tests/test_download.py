import hashlib
import subprocess

import pytest

from myclash_loon_rules import download as download_module
from myclash_loon_rules.download import candidate_urls, download, validate_url
from myclash_loon_rules.errors import BuildError

ALLOWED = {"raw.githubusercontent.com", "fastly.jsdelivr.net", "cdn.jsdelivr.net"}
URL = "https://fastly.jsdelivr.net/gh/owner/repository@meta/geo/rule.mrs"


def test_validate_url_accepts_allowlisted_https():
    validate_url("https://raw.githubusercontent.com/a/b.yaml", ALLOWED)


@pytest.mark.parametrize(
    "url",
    [
        "http://raw.githubusercontent.com/a/b.yaml",
        "https://example.com/a.yaml",
        "https://user@raw.githubusercontent.com/a.yaml",
        "https://raw.githubusercontent.com/a/b.yaml\nDOMAIN,evil.example",
    ],
)
def test_validate_url_rejects_unsafe_urls(url):
    with pytest.raises(BuildError):
        validate_url(url, ALLOWED)


def test_candidate_urls_adds_jsdelivr_and_github_mirrors():
    assert candidate_urls(URL) == [
        URL,
        "https://cdn.jsdelivr.net/gh/owner/repository@meta/geo/rule.mrs",
        "https://raw.githubusercontent.com/owner/repository/meta/geo/rule.mrs",
    ]


def test_candidate_urls_keeps_non_jsdelivr_url():
    url = "https://raw.githubusercontent.com/a/b.yaml"

    assert candidate_urls(url) == [url]


def _completed(returncode: int, stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(["curl"], returncode, "", stderr)


def test_download_falls_back_and_replaces_part_file(tmp_path, monkeypatch):
    calls = []

    def fake_curl(url, destination, **kwargs):
        calls.append(url)
        if "fastly" in url:
            return _completed(22, "403")
        destination.write_bytes(b"rules")
        return _completed(0)

    monkeypatch.setattr(download_module.shutil, "which", lambda _: "/usr/bin/curl")
    monkeypatch.setattr(download_module, "_curl", fake_curl)
    destination = tmp_path / "rule.mrs"

    digest = download(
        URL,
        destination,
        allowed_hosts=ALLOWED,
        timeout=1,
        retries=1,
        max_bytes=1024,
    )

    assert calls == candidate_urls(URL)[:2]
    assert destination.read_bytes() == b"rules"
    assert digest == hashlib.sha256(b"rules").hexdigest()
    assert not destination.with_suffix(".mrs.part").exists()


@pytest.mark.parametrize("content", [b"", b"x" * 11])
def test_download_rejects_empty_or_oversized_response(tmp_path, monkeypatch, content):
    def fake_curl(url, destination, **kwargs):
        destination.write_bytes(content)
        return _completed(0)

    monkeypatch.setattr(download_module.shutil, "which", lambda _: "/usr/bin/curl")
    monkeypatch.setattr(download_module, "_curl", fake_curl)
    destination = tmp_path / "rule.mrs"

    with pytest.raises(BuildError):
        download(
            URL,
            destination,
            allowed_hosts=ALLOWED,
            timeout=1,
            retries=1,
            max_bytes=10,
        )

    assert not destination.exists()
    assert not destination.with_suffix(".mrs.part").exists()


def test_download_reports_all_failed_candidates(tmp_path, monkeypatch):
    monkeypatch.setattr(download_module.shutil, "which", lambda _: "/usr/bin/curl")
    monkeypatch.setattr(
        download_module,
        "_curl",
        lambda *args, **kwargs: _completed(22, "403"),
    )

    with pytest.raises(BuildError, match="403"):
        download(
            URL,
            tmp_path / "rule.mrs",
            allowed_hosts=ALLOWED,
            timeout=1,
            retries=1,
            max_bytes=10,
        )
