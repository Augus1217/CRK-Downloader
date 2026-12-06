# ck-downloader — CookieRun: Kingdom Asset Downloader

[English](#english) | [繁體中文](#繁體中文)

---

<a id="english"></a>

## English

Download, decrypt, and extract game assets from **CookieRun: Kingdom** —
XAPK/IPA packages and the DevPlay CDN, both current and historical versions.

Architecture inspired by
[Blue-Archive-Asset-Downloader](https://github.com/ZM-Kimu/Blue-Archive-Asset-Downloader).

| Phase | Status |
|---|---|
| extract (XAPK/IPA → decrypt → assets) | ✅ |
| index / search | ✅ |
| CDN download (current & historical versions) | ✅ |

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
pip install -e .        # Python 3.10+
```

### Usage

```shell
# Extract everything from an XAPK
ck-downloader extract --xapk CookieRun_7.9.102_APKPure.xapk

# Download + decrypt the full CDN content of any version
ck-downloader download -rh Ui8B1i7Wu3oJl2ro --out cdndownload

# Estimate the size first
ck-downloader download -rh Ui8B1i7Wu3oJl2ro --dry

# Older versions: 7.8 and below use a plaintext manifest + BuildKey
ck-downloader download -rh P9Iv2I9iz3ATKzuw \
  -bk 63ea3a57-0baf-407e-bfc3-8fc570d3f252 --out cdn70

# Pre-7.x versions: recovered via Wayback Machine (see scripts/find_roots.py)
ck-downloader download -rh kZpeAURXJxCmnheb \
  --prefix 4934B0EB23D6CBF777950EF0B5A3160CF7DACBB3 --out hist2022

# 2021 roots are token-less and unencrypted — no flags needed
ck-downloader download -rh b8K2pap1iKrlRREb --out hist2021

# 2020 pre-launch roots can exist only on the staging CDN
ck-downloader download -rh vBoLX7sIzH5kCeVa \
  --cdn-host static-stg.devscdn.com --out hist2020

# Unreleased 7.x builds are still registered (first 7.7 patch, never shipped;
# see scripts/qa_registry.py --host account.prod.devsisters.cloud)
ck-downloader download -rh bKHP6laDxZqEFJCL \
  -bk 6cabaee3-0d62-458c-84f6-4f35a41330c3 --out unreleased77

# Build an index and search it
ck-downloader index --extract-dir Extracted
ck-downloader search cookie0661 gacha
```

### Known limitations

- The `fsb5` audio package is optional (`pip install fsb5` to enable voice
  extraction).
- CDN roots older than 7.x are no longer handed out by the production API; known
  ones: 2021 (1.1.31), 2022 (3.11.x, Wayback) and 2023 (4.14.x, Wayback).
- From 7.9 on, every build carries its own `version_compatibility_key`; builds
  that never shipped (7.9.201, 7.11.001) cannot be opened without their binary.
- Some 2020 pre-launch roots exist only on `static-stg.devscdn.com` (404 on the
  production host); pass `--cdn-host static-stg.devscdn.com` for those.

---

<a id="繁體中文"></a>

## 繁體中文

從 **CookieRun: Kingdom（薑餅人王國）** 下載、解密、提取遊戲資產——
支援 XAPK/IPA 包與 DevPlay CDN，現行版與歷史版本都可以。

架構靈感取自
[Blue-Archive-Asset-Downloader](https://github.com/ZM-Kimu/Blue-Archive-Asset-Downloader)。

| 階段 | 狀態 |
|---|---|
| 提取（XAPK/IPA → 解密 → 素材） | ✅ |
| 索引／搜尋 | ✅ |
| CDN 下載（現行版＋歷史版本） | ✅ |

### 為什麼開源

2026-11-30，Devsisters 台灣分社解散。台灣玩家失去的是陪我們玩了好幾年的
在地團隊。**所以這個專案是台灣玩家的報復行為**：你關掉分社，我們就把
下載與解密工具開源。程式碼全部公開——沒有鎖、沒有邀請碼。想留什麼，
自己留。

> 資產版權仍屬 Devsisters。僅供教育研究與個人備份，使用風險自負。

### 安裝

```shell
pip install -e .        # Python 3.10+
```

### 使用

```shell
# 從 XAPK 提取全部
ck-downloader extract --xapk CookieRun_7.9.102_APKPure.xapk

# 下載＋解密任意版本的完整 CDN 內容
ck-downloader download -rh Ui8B1i7Wu3oJl2ro --out cdndownload

# 先估大小不下載
ck-downloader download -rh Ui8B1i7Wu3oJl2ro --dry

# 7.8 以前的版本：明文清單＋BuildKey
ck-downloader download -rh P9Iv2I9iz3ATKzuw \
  -bk 63ea3a57-0baf-407e-bfc3-8fc570d3f252 --out cdn70

# 7.x 以前：從 Wayback Machine 回收（見 scripts/find_roots.py）
ck-downloader download -rh kZpeAURXJxCmnheb \
  --prefix 4934B0EB23D6CBF777950EF0B5A3160CF7DACBB3 --out hist2022

# 2021 的 root 沒有 token、沒有加密——不用任何參數
ck-downloader download -rh b8K2pap1iKrlRREb --out hist2021

# 2020 封測的 root 可能只存在於 staging CDN
ck-downloader download -rh vBoLX7sIzH5kCeVa \
  --cdn-host static-stg.devscdn.com --out hist2020

# 未公開的 7.x build 也還登記著（7.7 的第一個 patch，從未上架；
# 見 scripts/qa_registry.py --host account.prod.devsisters.cloud）
ck-downloader download -rh bKHP6laDxZqEFJCL \
  -bk 6cabaee3-0d62-458c-84f6-4f35a41330c3 --out unreleased77

# 建索引與搜尋
ck-downloader index --extract-dir Extracted
ck-downloader search cookie0661 gacha
```

### 已知限制

- `fsb5` 音訊套件為選用（`pip install fsb5` 可啟用語音提取）。
- 7.x 以前的 CDN root 已不再由正式環境 API 發放；目前已知的：
  2021（1.1.31）、2022（3.11.x，Wayback）、2023（4.14.x，Wayback）。
- 7.9 起每個 build 有自己的 `version_compatibility_key`；從未上架的 build
  （7.9.201、7.11.001）沒有它的二進位檔就打不開。
- 部分 2020 封測 root 只存在於 `static-stg.devscdn.com`（正式主機回 404）；
  抓這些要加 `--cdn-host static-stg.devscdn.com`。
