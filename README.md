<h4 align="right">
  <a href="README_zh.md">简体中文</a> | English
</h4>

<!-- PROJECT LOGO -->
<div align="center">

# Super Video Downloader

[![Forks][forks-shield]][forks-url]
[![Stargazers][stars-shield]][stars-url]
[![Issues][issues-shield]][issues-url]
[![Release][release-shield]][release-url]
[![Downloads][downloads-shield]][release-url]

[Releases](https://github.com/Planeshiffhter/supervideodownloader/releases) · [Report Bug](https://github.com/Planeshiffhter/supervideodownloader/issues/new?template=bug_report_en.yml) · [Request Feature](https://github.com/Planeshiffhter/supervideodownloader/issues/new?template=feature_request_en.yml)

</div>

<!-- FEATURES -->
## Features

* **Fast where it matters.** Every downloader is fast on a good connection. The real test is a bad one. Smart chunking without file merging. Auto-detects bandwidth. Real-browser TLS fingerprints, invisible to anti-bot checks.
* **One app instead of five.** Everything in one place, nothing watered down. `HTTP`, `Magnet/BT`, `FTP`, `M3U8`, `MPEG-DASH`, `eD2k`. `YouTube` and `Bilibili` with clip selection, any quality and subtitles, playlists and multi-part episodes. `GitHub` and `HuggingFace` with mirror acceleration.
* **See it. Sniff it. Download it.** A download button follows the video, any quality you want. The extension popup lists every medium on the page. Click it there, or just download as you normally would, the desktop app takes over seamlessly. No copying links, and authentication state carries over.
* **Native on every platform.** It shows in the details. One app, four systems, native experience everywhere. On Android, it records live M3U8 streams and keeps downloading in the background.
* **Always in control** Effortlessly. `aria2`-compatible RPC API for third-party tools. Change the URL, headers, or proxy mid-download. Progress is never lost.

<!-- ABOUT THE PROJECT -->
## About The Project

Super Video Downloader is a standalone GPLv3 fork of [Ghost-Downloader-3](https://github.com/XiaoYouChR/Ghost-Downloader-3). This checkout contains the desktop app, feature packs, and browser extension.

| Platform | Required Version | Architectures |
|:--|:--|:--|
| <img src="https://api.iconify.design/mdi/microsoft-windows.svg?color=%238B949E" width="16" height="16"> **Windows** | `10+` | `x86_64` / `arm64` |
| <img src="https://api.iconify.design/mdi/apple.svg?color=%238B949E" width="16" height="16"> **macOS** | `13.0+` | `x86_64` / `arm64` |
| <img src="https://api.iconify.design/mdi/linux.svg?color=%238B949E" width="16" height="16"> **Linux** | `glibc 2.35+` | `x86_64` / `arm64` |
| <img src="https://api.iconify.design/mdi/android.svg?color=%238B949E" width="16" height="16"> **Android** | `9.0+` | `arm64-v8a` |

> [!WARNING]
> Qt `6.6+` no longer supports CPUs without the `AVX` instruction set.

> [!TIP]
> **Arch Linux AUR support**: Community-maintained packages `ghost-downloader-bin` and `ghost-downloader-git` are now available (Maintainer: [@zxp19821005](https://github.com/zxp19821005))

<!-- SCREEN SHOTS -->
## Screenshots

https://github.com/user-attachments/assets/d97dc8c9-f320-4645-8dcd-0d9dc4cf2eab

![Demo](https://github.com/user-attachments/assets/6763c9e0-cd5d-450e-80f5-1e22adcff36e)

<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/android-recording-dark.webp" />
    <img src=".github/assets/android-recording-light.webp" width="236" alt="Recording a live stream on Android" />
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/android-tasks-dark.webp" />
    <img src=".github/assets/android-tasks-light.webp" width="236" alt="Download list on Android" />
  </picture>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/android-notification-dark.webp" />
    <img src=".github/assets/android-notification-light.webp" width="236" alt="Download complete notification on Android" />
  </picture>
</p>

<!-- COMMAND LINE -->
## Translation

Report translation issues or request languages in [Discussions](https://github.com/Planeshiffhter/supervideodownloader/discussions).

## Command Line

Install `ghd` from **Settings -> Command Line Tool**.

| Command | Description |
|:--|:--|
| `ghd probe <url>` | Preview a URL without adding a task |
| `ghd add <url>...` | Add and start tasks |
| `ghd tasks` | List tasks |
| `ghd task <taskId>` | Show task details |
| `ghd pause <taskId>...` | Pause tasks |
| `ghd start <taskId>...` | Resume tasks |
| `ghd remove <taskId>...` | Remove tasks and delete unfinished files |
| `ghd wait <taskId>...` | Wait for tasks to finish |

```sh
# see which files the torrent contains
ghd probe "https://example.com/a.torrent"
# download only files 0 and 3 into ./downloads
ghd add "https://example.com/a.torrent" --select 0,3 -o ./downloads
# wait until the download finishes
ghd wait tsk_0123
```

## Run from source

This standalone repository contains the desktop app and the browser extension,
including the Cat Catch source used by the extension build.

```sh
git clone https://github.com/Planeshiffhter/supervideodownloader.git
cd supervideodownloader
uv python install 3.13
uv sync --locked
uv run --no-sync Ghost-Downloader-3.py
```

## Browser extension

Run the following from the repository root with Node.js 24.

```sh
cd browser_extension/app
npm ci
npm run typecheck
npm run build
```

For Chromium, choose **Load unpacked** in the browser's extension manager and select
`browser_extension/chromium`. For Firefox development, open `about:debugging`,
choose **This Firefox**, and load `browser_extension/firefox/manifest.json` as a temporary add-on.
The desktop app also bundles the Chromium extension for its guided installation.

See [Dependency audit](DEPENDENCY_AUDIT.md) for the local Qt dependency and optional network services.

<!-- ROADMAP -->
## Roadmap

- [ ] Make the plugin API public (Feature Packs system is operational, API stabilizing)
- [ ] Enhanced task editing, such as binding multiple Sessions to one task

Visit [Open issues](https://github.com/Planeshiffhter/supervideodownloader/issues) to see all requested features (and known issues).

<!-- CONTRIBUTING -->
## Contributing

Contributions make the open source community an amazing place to learn, inspire, and create. Any contributions you make are **greatly appreciated**.

If you have a suggestion, fork the repo and create a pull request. You can also simply open an issue with the "Enhancement" tag. Don't forget to give the project a star! Thanks again!

1. Fork the Project
2. Create your Feature Branch (git checkout -b feature/AmazingFeature)
3. Commit your Changes (git commit -m 'Add some AmazingFeature')
4. Push to the Branch (git push origin feature/AmazingFeature)
5. Open a Pull Request

Thanks to all contributors who have participated in this project!

[![Contributors](https://contrib.rocks/image?repo=Planeshiffhter/supervideodownloader)](https://github.com/Planeshiffhter/supervideodownloader/graphs/contributors)

## Translation Contributors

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
## License

Distributed under the GPL v3.0 License. Open `LICENSE` for more details.

Copyright © 2023-2026 XiaoYouChR.

<!-- ACKNOWLEDGMENTS -->
## References

* [aioftp](https://github.com/aio-libs/aioftp) Ftp client/server for asyncio
* [cat-catch](https://github.com/xifangczy/cat-catch) Browser Resource Sniffing Extension
* [desktop-notifier](https://github.com/samschott/desktop-notifier) Python library for cross-platform desktop notifications
* [FFmpeg](https://ffmpeg.org/) A complete, cross-platform solution to record, convert and stream audio and video
* [Kelpie](https://github.com/XiaoYouChR/Kelpie) The eD2k download engine behind Super Video Downloader's eD2k support
* [libtorrent](https://github.com/arvidn/libtorrent) An efficient feature complete C++ bittorrent implementation
* [loguru](https://github.com/Delgan/loguru) A library which aims to bring enjoyable logging in Python
* [m3u8](https://github.com/globocom/m3u8) Python m3u8 parser
* [mpegdash](https://github.com/sangoma/mpegdash) MPEG-DASH MPD parser
* [N_m3u8DL-RE](https://github.com/nilaoda/N_m3u8DL-RE) Cross-platform DASH/HLS/MSS download tool powering Super Video Downloader's M3U8 support
* [Nuitka](https://github.com/Nuitka/Nuitka) The Python compiler
* [PyQt-Fluent-Widgets](https://github.com/zhiyiYo/PyQt-Fluent-Widgets) Powerful, extensible, and elegant Fluent Design-style widget library
* [PySide6](https://github.com/PySide/pyside-setup) The official Python module
* [QuickJS-NG](https://github.com/quickjs-ng/quickjs) A small and embeddable JavaScript engine
* [uvloop](https://github.com/MagicStack/uvloop) Ultra fast asyncio event loop
* [winloop](https://github.com/Vizonex/Winloop) An alternative to uvloop for Windows
* [wreq](https://github.com/0x676e67/wreq-python) An ergonomic Python HTTP client with TLS fingerprint emulation
* [yt-dlp](https://github.com/yt-dlp/yt-dlp) A feature-rich command-line audio/video downloader

## Acknowledgments

* [@zhiyiYo](https://github.com/zhiyiYo/) is amazing and provided a lot of help for this project.
* [@空糖_SuGar](https://github.com/SuGar0218/) designed the project banner (the current version is a 3D remake based on the original design).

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
