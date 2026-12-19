# ck-downloader — CookieRun: Kingdom Asset Downloader

[English](#english) | [繁體中文](#繁體中文)

---

<a id="english"></a>

## English

Download, decrypt, extract, and index assets from **CookieRun: Kingdom** —
supporting `.xapk`, `.apkm`, `.apk`, `.ipa`, device caches, and the DevPlay CDN
(current releases and recovered historical versions).

Architecture inspired by
[Blue-Archive-Asset-Downloader](https://github.com/ZM-Kimu/Blue-Archive-Asset-Downloader).

| Capability | Status |
|---|---|
| Package extract (`.xapk` / `.apkm` / `.apk` / `.ipa`) | ✅ |
| Concurrent & resumable CDN download (`2021`, `legacy-json`, `zip`) | ✅ |
| Unified asset extractor (`PNG`, `OGG`, `MP4`, `OBJ`, `Spine`, `MonoBehaviour`, `.zeml` v1/v2) | ✅ |
| Package introspection (`BuildKey` + `VersionCompatibilityKey` + `/v4/metadata` oracle) | ✅ |
| Index / search (`cookieNNNN` ↔ character names, bundles, localization) | ✅ |

### Why open source

On **2026-11-30** Devsisters shut down its Taiwan branch. Local players lost
the team they'd played with for years. **So this project is retaliation from
Taiwan's players**: you close our branch, we open-source the download and
decryption toolchain. All code public — no locks, no invite codes. Preserve
what you love.

> Assets © Devsisters. Educational research & personal backup only; use at
> your own risk.

### Install

```shell
pip install -e .             # Python 3.10+
pip install -e ".[audio]"    # optional: enable FSB5 -> .ogg voice extraction
```

### Quickstart

```shell
# List built-in public & historical versions (2020 - 7.11.202)
ck-downloader versions

# Download + decrypt + extract a version in one pass (resumable, concurrent)
ck-downloader download --version latest --out cdndownload --extract

# Or resolve directly from any newer .xapk / .apkm / .apk (extracts BuildKey + compat key)
ck-downloader download --from-apk CookieRun.apkm --out cdndownload --extract --layout bundle

# Estimate size first / run headless for scripts
ck-downloader download --version 2021 --dry --json

# Extract only from an existing package or a downloaded dec/ directory
ck-downloader extract --xapk CookieRun.xapk --out Extracted --layout bundle --export-spine
ck-downloader extract-dec cdndownload/dec Extracted --layout type --export-spine

# Index & search (works on both Extracted/ and CDN cdndownload/ directories)
ck-downloader index --extract-dir cdndownload
ck-downloader search "GingerBrave" --json
```

### CLI Commands

Every command supports `--json` for machine-readable output (logs move to `stderr`).

| Command | Purpose |
|---|---|
| `versions` | List built-in public releases & historical roots (`2020`, `2021`, `3.11`, `4.14`, `7.0`–`7.11`) |
| `resolve` | Resolve `resource_hash` / `BuildKey` / `prefix` from `--version`, `--from-apk`, or `-rh` (`--probe` fetches manifest stats) |
| `buildkey <path>` | Inspect `.apk`/`.xapk`/`.apkm`/dir/`global-metadata.dat` for version, `compat_key`, and `BuildKey` |
| `download` | Concurrent HTTP pool (`-j 8`), retries, SHA-1 checkpoint resume, optional `--extract` |
| `extract-dec` | Unpack `dec/` containers into `images/`, `sprites/`, `audio/`, `video/`, `text/`, `meshes/`, `zip/`, `mono/` (or `--layout bundle`) |
| `extract` | Decrypt & extract `.xapk` / `.apkm` / `.apk` using the unified `extract-dec` engine |
| `index` / `search` | Build searchable bundle/linker/localization/`cookieNNNN` index from `Extracted/` or `cdndownload/` |
| `diff` | Compare two `manifest.json` files and emit a `--list` JSON for incremental `download` |
| `spine` | Merge multi-skin `.atlas` files into `<skeleton>.atlas` for Spine Skeleton Viewer |
| `find-roots` | Query Wayback Machine CDX for archived DevPlay CDN roots |
| `probe-registry` | Query DevPlay `/v4/metadata` registry (`qa` / `prod`) |
| `ipa` / `ingest` / `sync` | Extract iOS `.ipa`, `adb pull` device caches, or APKPure CI mirror |

### Architecture

Three layers, enforced by `tests/test_architecture.py`:

- `domain/` — pure CRK rules with no I/O: models (`CatalogEntry`, `ResolvedTarget`, `ZipEntry`, …),
  era/password rules (`zip_password_candidates`, `patchset_zip_password`, `is_encrypted_era`) and
  payload format sniffing / naming (`sniff_container`, `looks_like_text`, `is_protobuf_wire`).
- `infrastructure/` — adapters: CDN/HTTP, crypto (`decrypt_payload` unified sniff→v2→legacy pipeline,
  `parse_zip_any`, `read_zip_first`), Android package inspection, XAPK/APKM, ZEML, catalog data.
- `application/` — use cases (`download`, `extract`, `extract_dec`, `ipa`, `ingest`, `indexer`, `sync`,
  `staging`, `catalog_ops`, …). `cli.py` only calls `application/` (plus `domain/` constants).

`domain/` never imports `application/` or `infrastructure/`; `infrastructure/` never imports
`application/` or `cli`; `cli.py` never imports `infrastructure/` directly.

### Known limitations

- `fsb5` is optional (`pip install "ck-downloader[audio]"`); without it, audio banks are saved as raw `.bank` files under `fmod/`.
- DevPlay's production API no longer issues `resource_hash` for builds older than 7.x; built-in presets include recovered 2020–2023 roots (`0.1.8`–`1.1.31`, `3.11.x`, `4.14.x`).
- From 7.9 onward, querying DevPlay for a new update requires that build's `version_compatibility_key` and `BuildKey` (pass `--from-apk` once you have the update package).
- Some 2020 pre-launch roots live only on `static-stg.devscdn.com` (`versions` handles `--cdn-host` automatically).

---

<a id="繁體中文"></a>

## 繁體中文

從 **CookieRun: Kingdom（薑餅人王國）** 下載、解密、解包與索引遊戲資產——
支援 `.xapk`、`.apkm`、`.apk`、`.ipa`、裝置快取與 DevPlay CDN（含現行版與已回收之歷史版本）。

架構靈感取自
[Blue-Archive-Asset-Downloader](https://github.com/ZM-Kimu/Blue-Archive-Asset-Downloader)。

| 能力 | 狀態 |
|---|---|
| 封裝包解包（`.xapk` / `.apkm` / `.apk` / `.ipa`） | ✅ |
| 多執行緒續傳 CDN 下載（`2021`、`legacy-json`、`zip`） | ✅ |
| 統一素材抽取引擎（`PNG`、`OGG`、`MP4`、`OBJ`、`Spine`、`MonoBehaviour`、`.zeml` v1/v2） | ✅ |
| 安裝包自省（自動抽 `BuildKey` ＋ `VersionCompatibilityKey` ＋ 查詢 `/v4/metadata`） | ✅ |
| 索引／搜尋（`cookieNNNN` ↔ 角色名稱、bundle、本地化字串） | ✅ |

### 為什麼開源

2026-11-30，Devsisters 台灣分社解散。台灣玩家失去的是陪我們玩了好幾年的
在地團隊。**所以這個專案是台灣玩家的報復行為**：你關掉分社，我們就把
下載與解密工具開源。程式碼全部公開——沒有鎖、沒有邀請碼。想留什麼，
自己留。

> 資產版權仍屬 Devsisters。僅供教育研究與個人備份，使用風險自負。

### 安裝

```shell
pip install -e .             # Python 3.10+
pip install -e ".[audio]"    # 選用：啟用 FSB5 -> .ogg 語音解包
```

### 快速上手

```shell
# 列出內建公開版與歷史 CDN root（2020 - 7.11.202）
ck-downloader versions

# 一條指令完成下載＋解密＋解包（支援多執行緒與斷點續傳）
ck-downloader download --version latest --out cdndownload --extract

# 遇到未來新版：直接指向 .xapk / .apkm / .apk，自動抽 BuildKey 與相容性 key 並向官網查端點
ck-downloader download --from-apk CookieRun.apkm --out cdndownload --extract --layout bundle

# 先估大小、不下載（支援 --json 輸出供腳本串接）
ck-downloader download --version 2021 --dry --json

# 單獨解包既有安裝包，或把 download 產出的 dec/ 拆成可用素材
ck-downloader extract --xapk CookieRun.xapk --out Extracted --layout bundle --export-spine
ck-downloader extract-dec cdndownload/dec Extracted --layout type --export-spine

# 建立索引並搜尋（Extracted/ 與 CDN cdndownload/ 皆可直接索引，不需再帶 --xapk）
ck-downloader index --extract-dir cdndownload
ck-downloader search "GingerBrave" --json
```

### 子命令總覽

所有子命令皆支援 `--json`（進度與診斷訊息會自動導向 `stderr`，`stdout` 只輸出乾淨 JSON）。

| 子命令 | 用途 |
|---|---|
| `versions` | 列出內建公開版本與歷史 CDN root（`2020`、`2021`、`3.11`、`4.14`、`7.0`–`7.11`） |
| `resolve` | 由 `--version`、`--from-apk` 或 `-rh` 解析目標（加 `--probe` 可先抓清單筆數與大小） |
| `buildkey <path>` | 自 `.apk`/`.xapk`/`.apkm`/目錄/`global-metadata.dat` 抽取版號、`compat_key` 與 `BuildKey` |
| `download` | 連線池並發下載（`-j 8`）、自動重試、SHA-1 續傳檢查點，可選 `--extract` 直接解包 |
| `extract-dec` | 將 `dec/` 解成 `images/`、`sprites/`、`audio/`、`video/`、`text/`、`meshes/`、`zip/`、`mono/`（或 `--layout bundle`） |
| `extract` | 使用統一的 `extract-dec` 引擎解密並解包 `.xapk` / `.apkm` / `.apk` |
| `index` / `search` | 針對 `Extracted/` 或 `cdndownload/` 建索引並搜尋角色名、`cookieNNNN`、bundle 與字串 |
| `diff` | 比對兩份 `manifest.json` 並產出可餵給 `download --list` 的增量／補檔清單 |
| `spine` | 將多頁 `.atlas` 合併為可直接拖入 Spine Skeleton Viewer 的 `<skeleton>.atlas` |
| `find-roots` | 透過 Wayback Machine CDX 搜尋殘存的歷史 CDN root |
| `probe-registry` | 查詢 DevPlay `/v4/metadata` 登記表（`qa` / `prod`） |
| `ipa` / `ingest` / `sync` | 解包 iOS `.ipa`、`adb pull` 裝置快取，或執行 APKPure CI 同步 |

### 架構

三層結構，由 `tests/test_architecture.py` 以 AST 強制檢查：

- `domain/` — 無 I/O 的純 CRK 規則：資料模型（`CatalogEntry`、`ResolvedTarget`、`ZipEntry` 等）、
  時代／密碼規則（`zip_password_candidates`、`patchset_zip_password`、`is_encrypted_era`）與
  容器嗅探／命名（`sniff_container`、`looks_like_text`、`is_protobuf_wire`）。
- `infrastructure/` — 轉接層：CDN／HTTP、加解密（`decrypt_payload` 統一 sniff→v2→legacy 管線、
  `parse_zip_any`、`read_zip_first`）、Android 套件自省、XAPK/APKM、ZEML 與內建目錄資料。
- `application/` — 用例層（`download`、`extract`、`extract_dec`、`ipa`、`ingest`、`indexer`、`sync`、
  `staging`、`catalog_ops` 等）；`cli.py` 只呼叫 `application/`（以及 `domain/` 常數）。

邊界：`domain/` 不匯入 `application/` 或 `infrastructure/`；`infrastructure/` 不匯入
`application/` 或 `cli`；`cli.py` 不直接匯入 `infrastructure/`。

### 已知限制

- `fsb5` 為選用套件（`pip install "ck-downloader[audio]"`）；未安裝時音效庫會原樣保存為 `fmod/*.bank` 而不中斷解包。
- DevPlay 正式環境 API 已停止發放 7.x 以前版本的 `resource_hash`；內建目錄已收錄已回收的 2020–2023 歷史 root（`0.1.8`–`1.1.31`、`3.11.x`、`4.14.x`）。
- 7.9 起向 DevPlay 查詢新版必須附帶該版本的 `version_compatibility_key` 與 `BuildKey`；新版釋出後直接傳入 `--from-apk` 即可自動抽取。
- 部分 2020 封測 root 僅存在於 `static-stg.devscdn.com`（透過 `versions` / `--version` 會自動帶入正確主機）。
