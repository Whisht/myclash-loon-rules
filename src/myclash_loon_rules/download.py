import hashlib
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlparse

from .errors import BuildError


def validate_url(url: str, allowed_hosts: set[str]) -> None:
    if any(ord(character) < 32 or ord(character) == 127 for character in url):
        raise BuildError(f"下载 URL 包含控制字符：{url!r}")
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise BuildError(f"只允许 HTTPS URL：{url!r}")
    if parsed.username or parsed.password:
        raise BuildError(f"下载 URL 不允许包含凭据：{url!r}")
    if parsed.hostname not in allowed_hosts:
        raise BuildError(f"下载域名不在允许列表中：{parsed.hostname}")


def candidate_urls(url: str) -> list[str]:
    candidates = [url]
    parsed = urlparse(url)
    prefix = "/gh/"
    if parsed.hostname == "fastly.jsdelivr.net" and parsed.path.startswith(prefix):
        parts = parsed.path[len(prefix) :].split("/", 2)
        if len(parts) == 3:
            owner, repository_and_ref, file_path = parts
            repository, separator, ref = repository_and_ref.partition("@")
            if separator and owner and repository and ref and file_path:
                candidates.extend(
                    [
                        f"https://cdn.jsdelivr.net/gh/{owner}/{repository}@{ref}/{file_path}",
                        f"https://raw.githubusercontent.com/{owner}/{repository}/{ref}/{file_path}",
                    ]
                )
    return list(dict.fromkeys(candidates))


def _curl(
    url: str,
    destination: Path,
    *,
    timeout: int,
    retries: int,
    max_bytes: int,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            "curl",
            "--fail",
            "--silent",
            "--show-error",
            "--retry",
            str(retries),
            "--connect-timeout",
            str(timeout),
            "--max-time",
            str(timeout * retries),
            "--max-filesize",
            str(max_bytes),
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--tlsv1.2",
            "--output",
            str(destination),
            url,
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=timeout * retries + 30,
    )


def download(
    url: str,
    destination: Path,
    *,
    allowed_hosts: set[str],
    timeout: int,
    retries: int,
    max_bytes: int,
) -> str:
    if not shutil.which("curl"):
        raise BuildError("构建需要 curl")
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_suffix(destination.suffix + ".part")
    failures = []
    for candidate in candidate_urls(url):
        validate_url(candidate, allowed_hosts)
        result = _curl(
            candidate,
            temporary,
            timeout=timeout,
            retries=retries,
            max_bytes=max_bytes,
        )
        if result.returncode != 0:
            temporary.unlink(missing_ok=True)
            failures.append(f"{candidate}: {result.stderr.strip()}")
            continue
        if not temporary.is_file() or temporary.stat().st_size == 0:
            temporary.unlink(missing_ok=True)
            failures.append(f"{candidate}: empty response")
            continue
        if temporary.stat().st_size > max_bytes:
            temporary.unlink(missing_ok=True)
            raise BuildError(f"下载文件超过大小限制：{url}")
        temporary.replace(destination)
        return hashlib.sha256(destination.read_bytes()).hexdigest()
    raise BuildError(f"下载失败：{url}（{'；'.join(failures)}）")
