# Dependency audit

## Build dependencies

| Dependency | Resolution | License |
| --- | --- | --- |
| `pyside6-fluent-widgets` | Local source at `vendor/PyQt-Fluent-Widgets`. Tag `v1.11.3.1` resolves to `0d99e637d03817073b802d0a26be046f9f50ee23`. | [GPLv3](vendor/PyQt-Fluent-Widgets/LICENSE) |
| Cat Catch | Existing tracked source at `browser_extension/upstream`, consumed by the extension build. | [GPLv3](browser_extension/upstream/LICENSE) |

There are zero external Git package dependencies in the Python and npm manifests and
lockfiles. Python and JavaScript registry packages are resolved by `uv.lock` and
`browser_extension/app/package-lock.json`. The vendor pin is recorded in
[VERSIONS.lock](VERSIONS.lock). Both source trees are tracked as ordinary files.

Release packaging can download platform-specific tools and binary assets. The build
workflow is manual. A tag or GitHub release requires explicitly selecting
**Create Release** on this repository's `main` branch. The push-triggered test workflow
has read-only repository permissions.

## Optional runtime services

These services are used when the corresponding feature is used, a separate runtime is
installed, or an update is requested. Their availability can affect those operations.

| Component | Services |
| --- | --- |
| Application and pack updates | GitHub API and Releases for `Planeshiffhter/supervideodownloader`, plus raw GitHub content for the version manifest and pack archives. |
| `yt_dlp_pack` | YouTube pages, oEmbed, and media endpoints through yt-dlp. Optional runtime installation uses PyPI for yt-dlp and yt-dlp-ejs and GitHub Releases for QuickJS. |
| `bili_pack` | Bilibili account and QR/SMS login, video and series metadata, playback, subtitles, danmaku, and media CDNs. |
| `m3u8_pack` and `ffmpeg_pack` | User-supplied HLS or DASH sources and media hosts. Optional binary release downloads come from N_m3u8DL-RE and Ghost-Downloader-FFmpeg on GitHub. |
| `github_pack` | GitHub release assets, raw files, and archives, with configurable GitHub download proxies. |
| `huggingface_pack` | Hugging Face model and dataset APIs and file hosts, with an optional mirror and user token. |
| `bittorrent_pack` and `ed2k_pack` | Trackers, peers and bootstrap lists. Optional Kelpie binary downloads use its upstream GitHub releases. |
| `arxiv_pack` and `jack_yao` | arXiv article and PDF endpoints, and the configured SharePoint catalogue for Jack Yao resources. |
| `http_pack`, `ftp_pack`, `wrapped_link_pack`, and `zip_pack` | Hosts from user-supplied URLs, including URLs decoded from wrapped links. |
| Browser extension | Site pages and media CDNs. YouTube requests can be handed to the desktop extractor. Instagram and Facebook use site-specific media resolution, and generic detection handles formats used by sites such as TikTok and Vimeo. Pairing and task submission use the desktop application's loopback WebSocket service. |

The desktop build, unit tests, and browser extension build require no
upstream application checkout or browser-store account.
