<h4 align="right">
  简体中文 | <a href="README.md">English</a>
</h4>

<!-- PROJECT LOGO -->
<div align="center">

# Super Video Downloader

[![Forks][forks-shield]][forks-url]
[![Stargazers][stars-shield]][stars-url]
[![Issues][issues-shield]][issues-url]
[![Release][release-shield]][release-url]
[![Downloads][downloads-shield]][release-url]

[发布版本](https://github.com/Planeshiffhter/supervideodownloader/releases) · [报告问题](https://github.com/Planeshiffhter/supervideodownloader/issues/new?template=bug_report.yml) · [功能需求](https://github.com/Planeshiffhter/supervideodownloader/issues/new?template=feature_request.yml)

</div>

<!-- FEATURES -->
## 功能特性

* **快在刀刃。** 好网快是本分，烂网快才是本事。智能分块无需合并文件，自动适配带宽。真实浏览器 TLS 指纹，不触发风控。
* **合而不同。** 集大成，而不失其专。`HTTP`、`磁力/BT`、`FTP`、`M3U8`、`MPEG-DASH`、`eD2k` 全协议通吃。`YouTube` 与 `Bilibili` 框选片段、任意画质与字幕、播放列表与合集分 P。`GitHub` 与 `HuggingFace` 镜像加速。
* **一触即发。** 下载按钮跟随视频画面，任意画质随心选。扩展窗口列出页面上所有媒体，在扩展中点一下，或者仅是照常下载，桌面端无缝接管。链接不用复制，而且带着验证状态。
* **始终如一。** 细节见真章。同一个软件，四个系统，体验处处原生。Android 端同样支持直播录制与后台下载。
* **尽在掌控。** 游刃有余。兼容 `aria2` RPC API，第三方工具直接推送。下载途中改链接、改请求头、改代理，进度不丢失。

<!-- ABOUT THE PROJECT -->
## 关于本项目

始于兴趣，最初是为了帮一位 B 站 UP 主整合资源。如今已覆盖四大平台、支持几乎所有主流下载协议，功能包插件体系也在逐步开放中。

| 平台 | 版本要求 | 架构支持 |
|:--|:--|:--|
| <img src="https://api.iconify.design/mdi/microsoft-windows.svg?color=%238B949E" width="16" height="16"> **Windows** | `10+` | `x86_64` / `arm64` |
| <img src="https://api.iconify.design/mdi/apple.svg?color=%238B949E" width="16" height="16"> **macOS** | `13.0+` | `x86_64` / `arm64` |
| <img src="https://api.iconify.design/mdi/linux.svg?color=%238B949E" width="16" height="16"> **Linux** | `glibc 2.35+` | `x86_64` / `arm64` |
| <img src="https://api.iconify.design/mdi/android.svg?color=%238B949E" width="16" height="16"> **Android** | `9.0+` | `arm64-v8a` |

> [!WARNING]
> 由于 Qt `6.6+` 已经不再支持 `不支持 AVX 指令集的 CPU`

> [!TIP]  
> **Arch Linux AUR 支持**：现已可通过社区维护的软件包 `ghost-downloader-bin` 和 `ghost-downloader-git` 进行安装（维护者：[@zxp19821005](https://github.com/zxp19821005)）

<!-- SCREEN SHOTS -->
## 截图

https://github.com/user-attachments/assets/c1e21cdd-4454-4df3-b55a-6bc010709c74

![Demo](https://github.com/user-attachments/assets/6763c9e0-cd5d-450e-80f5-1e22adcff36e)

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/android-recording-dark.webp" />
    <img src=".github/assets/android-recording-light.webp" width="236" alt="Android 端录制直播" />
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/android-tasks-dark.webp" />
    <img src=".github/assets/android-tasks-light.webp" width="236" alt="Android 端下载列表" />
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/android-notification-dark.webp" />
    <img src=".github/assets/android-notification-light.webp" width="236" alt="Android 端下载完成通知" />
  </picture>
</p>

<!-- COMMAND LINE -->
## 翻译

请在 [Discussions](https://github.com/Planeshiffhter/supervideodownloader/discussions) 反馈翻译问题或申请新增语言。

## 命令行

在 **设置 -> 命令行工具** 中安装 `ghd` 后即可使用。

| 命令 | 作用 |
|:--|:--|
| `ghd probe <url>` | 预览链接，不添加任务 |
| `ghd add <url>...` | 添加并开始任务 |
| `ghd tasks` | 列出任务 |
| `ghd task <taskId>` | 查看任务详情 |
| `ghd pause <taskId>...` | 暂停任务 |
| `ghd start <taskId>...` | 继续任务 |
| `ghd remove <taskId>...` | 移除任务，并删除未完成的文件 |
| `ghd wait <taskId>...` | 等待任务结束 |

```sh
# 查看种子包含哪些文件
ghd probe "https://example.com/a.torrent"
# 只下载其中第 0、3 个文件，保存到 ./downloads
ghd add "https://example.com/a.torrent" --select 0,3 -o ./downloads
# 等待下载完成
ghd wait tsk_0123
```

## 从源码运行

```sh
git clone https://github.com/Planeshiffhter/supervideodownloader.git
cd supervideodownloader
uv python install 3.13
uv sync --locked
uv run --no-sync Ghost-Downloader-3.py
```

请参阅[浏览器扩展构建步骤](README.md#browser-extension)和[依赖审计](DEPENDENCY_AUDIT.md)。

<!-- ROADMAP -->
## 计划

- [ ] 面向外部开发者公开插件 API（功能包体系已运作，API 稳定中）
- [ ] 更强大的任务编辑功能（一个任务绑定多个 Sessions 等）

到 [Open issues](https://github.com/Planeshiffhter/supervideodownloader/issues) 页面查看所有被请求的功能 (以及已知的问题) 。

<!-- CONTRIBUTING -->
## 贡献

贡献让开源社区成为了一个非常适合学习、启发和创新的地方。你所做出的任何贡献都是**受人尊敬**的。

如果你有好的建议，请分支（Fork）本仓库并且创建一个拉取请求（Pull Request）。你也可以简单地创建一个议题（Issue），并且添加标签「Enhancement」。不要忘记给项目点一个 Star！再次感谢！

1. 复刻（Fork）本项目
2. 创建你的 Feature 分支 (git checkout -b feature/AmazingFeature)
3. 提交你的变更 (git commit -m 'Add some AmazingFeature')
4. 推送到该分支 (git push origin feature/AmazingFeature)
5. 创建一个拉取请求（Pull Request）

感谢所有为该项目做出贡献的人！

[![Contributors](http://contrib.nn.ci/api?repo=Planeshiffhter/supervideodownloader)](https://github.com/Planeshiffhter/supervideodownloader/graphs/contributors)

## 翻译贡献者

<!-- CROWDIN-CONTRIBUTORS-START -->
<table>
  <tbody>
    <tr>
      <td align="center" valign="top">
        <a href="https://crowdin.com/profile/XiaoYouChR"><img alt="logo" style="width: 64px" src="https://crowdin-static.cf-downloads.crowdin.com/avatar/17224586/medium/8543b6654f23235a06e06daaede0dea7.jpg" />
          <br />
          <sub><b>XiaoYouChR</b></sub></a>
        <br />
        <sub><b>324042 words</b></sub>
      </td>
      <td align="center" valign="top">
        <a href="https://crowdin.com/profile/hzzmonet"><img alt="logo" style="width: 64px" src="https://crowdin-static.cf-downloads.crowdin.com/avatar/17541058/medium/6d2519b5176d5dc224526a18f945002e.jpeg" />
          <br />
          <sub><b>Nguyễn Anh Kiệt</b></sub>
          <br />
          <sub><b>(hzzmonet)</b></sub></a>
        <br />
        <sub><b>15061 words</b></sub>
      </td>
      <td align="center" valign="top">
        <a href="https://crowdin.com/profile/oocr"><img alt="logo" style="width: 64px" src="https://crowdin-static.cf-downloads.crowdin.com/avatar/18002969/medium/8dc2d6ceade5dc57fd4fccc62d874db0.jpeg" />
          <br />
          <sub><b>CHEONG-KYUN</b></sub>
          <br />
          <sub><b>(oocr)</b></sub></a>
        <br />
        <sub><b>6913 words</b></sub>
      </td>
      <td align="center" valign="top">
        <a href="https://crowdin.com/profile/Havokdan"><img alt="logo" style="width: 64px" src="https://crowdin-static.cf-downloads.crowdin.com/avatar/12607851/medium/a1ec7e6a771c303892d82c92015a3641_default.png" />
          <br />
          <sub><b>Daniel Neves</b></sub>
          <br />
          <sub><b>(Havokdan)</b></sub></a>
        <br />
        <sub><b>4481 words</b></sub>
      </td>
      <td align="center" valign="top">
        <a href="https://crowdin.com/profile/i0ntempest"><img alt="logo" style="width: 64px" src="https://crowdin-static.cf-downloads.crowdin.com/avatar/17636930/medium/f6bf4e67c7b87221f2e7e04345f8c6b2.jpeg" />
          <br />
          <sub><b>i0ntempest</b></sub></a>
        <br />
        <sub><b>2155 words</b></sub>
      </td>
      <td align="center" valign="top">
        <a href="https://crowdin.com/profile/ReM2812"><img alt="logo" style="width: 64px" src="https://crowdin-static.cf-downloads.crowdin.com/avatar/17626502/medium/8d12a395a224c0f9d5546a8e5621186c.jpg" />
          <br />
          <sub><b>ReM2812</b></sub></a>
        <br />
        <sub><b>1010 words</b></sub>
      </td>
      <td align="center" valign="top">
        <a href="https://crowdin.com/profile/ryuuDre"><img alt="logo" style="width: 64px" src="https://crowdin-static.cf-downloads.crowdin.com/avatar/18000817/medium/27dc57e2949e8cebf51ef86794abc1f3.png" />
          <br />
          <sub><b>Ryuu</b></sub>
          <br />
          <sub><b>(ryuuDre)</b></sub></a>
        <br />
        <sub><b>633 words</b></sub>
      </td>
      <td align="center" valign="top">
        <a href="https://crowdin.com/profile/s0990"><img alt="logo" style="width: 64px" src="https://crowdin-static.cf-downloads.crowdin.com/avatar/14938059/medium/c8029e289a5b05e7d8a92c07163323d8.png" />
          <br />
          <sub><b>Kay Xue學昀楷</b></sub>
          <br />
          <sub><b>(s0990)</b></sub></a>
        <br />
        <sub><b>602 words</b></sub>
      </td>
    </tr>
    <tr>
      <td align="center" valign="top">
        <a href="https://crowdin.com/profile/mediaket"><img alt="logo" style="width: 64px" src="https://crowdin-static.cf-downloads.crowdin.com/avatar/13669331/medium/ebf8aaccc9d72ed7690ac8aa7e116d8e.jpg" />
          <br />
          <sub><b>R. KETFI</b></sub>
          <br />
          <sub><b>(mediaket)</b></sub></a>
        <br />
        <sub><b>245 words</b></sub>
      </td>
      <td align="center" valign="top">
        <a href="https://crowdin.com/profile/Dima88888"><img alt="logo" style="width: 64px" src="https://crowdin-static.cf-downloads.crowdin.com/avatar/16304162/medium/706302f8224fffaf9d81f8cc4168ed24_default.png" />
          <br />
          <sub><b>Dima88888</b></sub></a>
        <br />
        <sub><b>115 words</b></sub>
      </td>
    </tr>
  </tbody>
</table>
<!-- CROWDIN-CONTRIBUTORS-END -->

<!-- LICENSE -->
## 许可证

根据 GPL v3.0 许可证分发。打开 `LICENSE` 查看更多内容。

Copyright © 2023-2026 XiaoYouChR.

<!-- ACKNOWLEDGMENTS -->
## 引用

* [aioftp](https://github.com/aio-libs/aioftp) Ftp client/server for asyncio
* [cat-catch](https://github.com/xifangczy/cat-catch) 猫抓 浏览器资源嗅探扩展
* [desktop-notifier](https://github.com/samschott/desktop-notifier) Python library for cross-platform desktop notifications
* [FFmpeg](https://ffmpeg.org/) A complete, cross-platform solution to record, convert and stream audio and video
* [Kelpie](https://github.com/XiaoYouChR/Kelpie) Super Video Downloader 的 eD2k 下载引擎
* [libtorrent](https://github.com/arvidn/libtorrent) An efficient feature complete C++ bittorrent implementation
* [loguru](https://github.com/Delgan/loguru) A library which aims to bring enjoyable logging in Python
* [m3u8](https://github.com/globocom/m3u8) Python m3u8 parser
* [mpegdash](https://github.com/sangoma/mpegdash) MPEG-DASH MPD parser
* [N_m3u8DL-RE](https://github.com/nilaoda/N_m3u8DL-RE) Cross-platform DASH/HLS/MSS download tool powering Super Video Downloader's M3U8 support
* [Nuitka](https://github.com/Nuitka/Nuitka) The Python compiler
* [PyQt-Fluent-Widgets](https://github.com/zhiyiYo/PyQt-Fluent-Widgets) 强大、可扩展、美观优雅的 Fluent Design 风格组件库
* [PySide6](https://github.com/PySide/pyside-setup) The official Python module
* [QuickJS-NG](https://github.com/quickjs-ng/quickjs) A small and embeddable JavaScript engine
* [uvloop](https://github.com/MagicStack/uvloop) Ultra fast asyncio event loop
* [winloop](https://github.com/Vizonex/Winloop) An alternative to uvloop for Windows
* [wreq](https://github.com/0x676e67/wreq-python) An ergonomic Python HTTP client with TLS fingerprint emulation
* [yt-dlp](https://github.com/yt-dlp/yt-dlp) A feature-rich command-line audio/video downloader

## 致谢

* [@zhiyiYo](https://github.com/zhiyiYo/) 是大佬！为该项目的开发提供了很多帮助！
* [@空糖_SuGar](https://github.com/SuGar0218/) 设计了项目的 Banner！（现版本为基于原设计的 3D 重制）

<!-- MARKDOWN LINKS & IMAGES -->
<!-- https://www.markdownguide.org/basic-syntax/#reference-style-links -->
[forks-shield]: https://img.shields.io/github/forks/Planeshiffhter/supervideodownloader.svg?style=for-the-badge
[forks-url]: https://github.com/Planeshiffhter/supervideodownloader/network/members
[stars-shield]: https://img.shields.io/github/stars/Planeshiffhter/supervideodownloader.svg?style=for-the-badge
[stars-url]: https://github.com/Planeshiffhter/supervideodownloader/stargazers
[issues-shield]: https://img.shields.io/github/issues/Planeshiffhter/supervideodownloader.svg?style=for-the-badge
[issues-url]: https://github.com/Planeshiffhter/supervideodownloader/issues
[release-shield]: https://img.shields.io/github/v/release/Planeshiffhter/supervideodownloader?style=for-the-badge
[release-url]: https://github.com/Planeshiffhter/supervideodownloader/releases/latest
[downloads-shield]: https://img.shields.io/github/downloads/Planeshiffhter/supervideodownloader/total?style=for-the-badge
