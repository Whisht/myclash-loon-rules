import shutil
import subprocess
from pathlib import Path

from .errors import BuildError
from .model import Provider


class Mihomo:
    def __init__(self, binary: str, version: str):
        self.binary = binary
        self.version = version

    def verify(self) -> None:
        resolved = shutil.which(self.binary) if "/" not in self.binary else self.binary
        if not resolved or not Path(resolved).is_file():
            raise BuildError(f"找不到 Mihomo：{self.binary}")
        try:
            result = subprocess.run(
                [resolved, "-v"],
                check=False,
                capture_output=True,
                text=True,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise BuildError(f"无法执行 Mihomo：{error}") from error
        output = f"{result.stdout}\n{result.stderr}"
        if result.returncode != 0 or f"v{self.version}" not in output:
            raise BuildError(f"Mihomo 版本不是 v{self.version}：{output.strip()}")

    def export(self, provider: Provider, source: Path, target: Path) -> str:
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            result = subprocess.run(
                [
                    self.binary,
                    "convert-ruleset",
                    provider.behavior,
                    provider.format,
                    str(source),
                    str(target),
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=300,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise BuildError(f"转换 {provider.name} 失败：{error}") from error
        if result.returncode != 0:
            raise BuildError(
                f"转换 {provider.name} 失败：{(result.stderr or result.stdout).strip()}"
            )
        if not target.is_file() or target.stat().st_size == 0:
            raise BuildError(f"转换 {provider.name} 后输出为空")
        try:
            return target.read_text(encoding="utf-8")
        except UnicodeDecodeError as error:
            raise BuildError(f"转换 {provider.name} 后输出不是 UTF-8：{error}") from error
