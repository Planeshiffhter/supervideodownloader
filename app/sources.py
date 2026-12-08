from __future__ import annotations

import asyncio
from asyncio.staggered import staggered_race
from dataclasses import dataclass
from pathlib import Path
from collections.abc import Callable
from typing import Any

from loguru import logger

# 取到的版本信息和文件会被安装执行，所以一律验证证书，不看用户设置
from app.client import buildClient, fetchFile
from app.models.task import TaskError


@dataclass(frozen=True)
class Repo:
    name: str


GITHUB_API = "https://api.github.com/repos"
GITHUB_RAW = "https://raw.githubusercontent.com"
GITHUB_DOWNLOAD = "https://github.com"
STAGGER_DELAY = 0.05


@dataclass(frozen=True)
class ReleaseAsset:
    name: str
    size: int
    downloadCount: int
    downloadUrl: str


@dataclass(frozen=True)
class Release:
    version: str
    publishedAt: str
    body: str
    pageUrl: str
    prerelease: bool
    assets: list[ReleaseAsset]

    @classmethod
    def fromResponse(cls, data: dict[str, Any]) -> Release:
        version = ""
        for key in ("tag_name", "name"):
            value = str(data.get(key) or "").strip()
            if value:
                version = value
                break

        assets = [
            ReleaseAsset(
                name=a.get("name", ""),
                size=a.get("size", 0),
                downloadCount=a.get("download_count", 0),
                downloadUrl=a.get("browser_download_url", ""),
            )
            for a in data.get("assets", [])
        ]

        return cls(
            version=version or "Unknown",
            publishedAt=data.get("published_at", "") or data.get("created_at", ""),
            body=data.get("body", "") or "",
            pageUrl=data.get("html_url", ""),
            prerelease=data.get("prerelease", False),
            assets=assets,
        )


async def fetchLatestRelease(repo: Repo) -> Release:
    url = f"{GITHUB_API}/{repo.name}/releases/latest"
    client = buildClient(headers={"accept": "application/vnd.github+json"}, timeout=15, shouldVerifySsl=True)
    try:
        resp = await client.get(url)
        resp.raise_for_status()
        return Release.fromResponse(await resp.json())
    except Exception as e:
        logger.debug("获取 {} release 失败: {}", repo.name, repr(e))
        raise TaskError("无法获取 {name} 的最新 release", name=repo.name) from e
    finally:
        client.close()


async def fetchJson(repo: Repo, branch: str, path: str) -> dict:
    client = buildClient(timeout=15, shouldVerifySsl=True)
    try:
        resp = await client.get(buildRawUrl(repo, branch, path))
        resp.raise_for_status()
        return await resp.json()
    except Exception as e:
        raise TaskError("无法获取 {name}/{branch}/{path}", name=repo.name, branch=branch, path=path) from e
    finally:
        client.close()


async def fetchRawFile(
    repo: Repo, branch: str, path: str, outputPath: Path,
    onProgress: Callable[[float], None] | None = None,
) -> None:
    await fetchFile(buildRawUrl(repo, branch, path), outputPath, onProgress=onProgress)


async def probeDownloadUrl(repo: Repo, tag: str, asset: str) -> str:
    url = buildDownloadUrl(repo, tag, asset)
    client = buildClient(headers={"Range": "bytes=0-0"}, timeout=10, shouldVerifySsl=True)
    try:
        resp = await client.get(url)
        try:
            resp.raise_for_status()
        finally:
            resp.close()
    except Exception as e:
        raise TaskError("无法下载 {name}/{tag}/{asset}", name=repo.name, tag=tag, asset=asset) from e
    finally:
        client.close()
    return url


async def fetchReleaseAsset(
    repo: Repo, tag: str, asset: str, outputPath: Path,
    onProgress: Callable[[float], None] | None = None,
) -> str:
    url = await probeDownloadUrl(repo, tag, asset)
    await fetchFile(url, outputPath, onProgress=onProgress)
    return url


PYPI_MIRRORS = {
    "pypi": "https://pypi.org/pypi",
    "bfsu": "https://mirrors.bfsu.edu.cn/pypi/web/json",
}
PYPI_FILES = "https://files.pythonhosted.org/packages/"
PYPI_FILES_MIRROR = "https://mirrors.bfsu.edu.cn/pypi/web/packages/"


def buildPypiUrl(package: str, *, source: str) -> str:
    base = PYPI_MIRRORS[source]
    if source == "bfsu":
        return f"{base}/{package}"
    return f"{base}/{package}/json"


async def fetchPypiReleases(package: str) -> dict[str, list[dict]]:
    async def attempt(source):
        url = buildPypiUrl(package, source=source)
        client = buildClient(timeout=15, shouldVerifySsl=True)
        try:
            resp = await client.get(url)
            resp.raise_for_status()
            return (await resp.json())["releases"]
        except Exception as e:
            logger.debug("从 {} 获取 PyPI {} 失败: {}", source, package, repr(e))
            raise
        finally:
            client.close()

    results = await asyncio.gather(*[attempt(s) for s in PYPI_MIRRORS], return_exceptions=True)
    succeeded = [r for r in results if not isinstance(r, BaseException)]
    if not succeeded:
        raise TaskError("无法获取 PyPI 包信息: {package}", package=package)
    releases: dict[str, list[dict]] = {}
    for result in reversed(succeeded):
        releases |= result
    return releases


async def fetchPypiFile(url: str, outputPath: Path, onProgress: Callable[[float], None] | None = None) -> None:
    async def probe(candidate):
        client = buildClient(headers={"Range": "bytes=0-0"}, timeout=10, shouldVerifySsl=True)
        try:
            resp = await client.get(candidate)
            try:
                resp.raise_for_status()
                return candidate
            finally:
                resp.close()
        except Exception as e:
            logger.debug("下载 {} 失败: {}", candidate, repr(e))
            raise
        finally:
            client.close()

    candidates = [url, url.replace(PYPI_FILES, PYPI_FILES_MIRROR, 1)] if url.startswith(PYPI_FILES) else [url]
    result, index, _ = await staggered_race([lambda c=c: probe(c) for c in candidates], STAGGER_DELAY)
    if index is None:
        raise TaskError("无法下载 {url}", url=url)
    await fetchFile(result, outputPath, onProgress=onProgress)


def buildDownloadUrl(repo: Repo, tag: str, asset: str) -> str:
    return f"{GITHUB_DOWNLOAD}/{repo.name}/releases/download/{tag}/{asset}"


def buildRawUrl(repo: Repo, branch: str, path: str) -> str:
    return f"{GITHUB_RAW}/{repo.name}/{branch}/{path}"
