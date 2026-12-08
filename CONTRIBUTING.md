# Contributing to Super Video Downloader

## 从源码运行

使用 uv 和 Python 3.13 安装锁定的依赖并运行桌面应用。报告问题时，请提供复现步骤、实际表现和相关日志。

```sh
uv sync --locked
uv run --no-sync Ghost-Downloader-3.py
uv run --no-sync Ghost-Downloader-3.py ghd --help
```

## Development checks

Run the desktop suite from the repository root. Set `QT_QPA_PLATFORM=offscreen` on headless Linux.

```sh
uv sync --locked
uv run --no-sync pytest
```

See the [browser extension build instructions](README.md#browser-extension) for its type check and build.
Open issues and pull requests in [Planeshiffhter/supervideodownloader](https://github.com/Planeshiffhter/supervideodownloader).
Include reproduction steps, expected behavior, and relevant logs in bug reports.

The project is licensed under [GPLv3](LICENSE). See [DEPENDENCY_AUDIT.md](DEPENDENCY_AUDIT.md)
for dependency provenance and the [compatibility entry point](README.md#run-from-source).
