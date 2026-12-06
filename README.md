# ck-downloader — CookieRun: Kingdom Asset Downloader/Extractor

[English](#english) | [繁體中文](#繁體中文)

---

<a id="english"></a>

## English

Asset downloader / extractor / decryption toolkit for **CookieRun: Kingdom**.
Architecture inspired by
[Blue-Archive-Asset-Downloader](https://github.com/ZM-Kimu/Blue-Archive-Asset-Downloader).

| Phase | Status |
|---|---|
| **Phase 1 — extract** (offline: XAPK/IPA → decrypt → extract) | ✅ working |
| **Phase 2 — index / search** (asset / cookie index) | ✅ working |
| **Phase 3 — download** (full CDN download + decrypt) | ✅ working |
| **History** (recover pre-7.x CDN roots from the Wayback Machine) | ✅ working |

### Why this project is open source

On **2026-11-30**, Devsisters shut down its **Taiwan branch** and moved all
Taiwan operations back to the Korean HQ. For Taiwanese players this wasn't a
routine reorganization — it was the local team we'd been playing with for years
getting dismantled.

**So this project is retaliation from Taiwan's players.** You close our branch,
we open-source the download & decryption toolchain so that everyone can
download, back up, and study any version of the game they love. All code is
public — no locks, no invite codes. If you want to preserve something, preserve
it yourself.

> Game assets remain © Devsisters. For educational research and personal backup
> only; use at your own risk.

### How it works

All CRK assets are packed inside the XAPK with `EncryptStream` (custom stream
cipher):

```
XAPK
└─ UnityDataAssetPack.apk
   ├─ assets/metadata.zeson              # manifest (two layers: Legacy-encrypted ZIP + ZipCrypto inner)
   └─ assets/android/<SHA1>.resource     # 2,552 encrypted assets (1.2 GB)
```

Decryption (`EncryptScheme.Legacy`, reversed from libil2cpp.so and verified
mathematically against CRCs):

```
key = SHA512(gpart + "qjtjtqjrjd!")          # gpart = basename of the manifest key, without extension
[0, 16384):       dec = enc ^ key[x % 64]
[16384, 16400):   gap (plaintext)
x ≡ 0 (mod 1025), x ≥ 16400:
                  dec = ROTL8(enc ^ key[x % 64], x % 8)     # ★ sparse points = byte rotation
everything else:  plaintext
```

Three container types: `ZIP` (ZipCrypto, password broken) / `UnityFS` v8
(parsed with UnityPy) / `FMOD bank`. Each `metadata.zeson` entry is
`{key, hash, size}`; the local file name is `hash` (SHA1), the `key` basename
is the gpart. Every bundle's scheme is recorded in `assetbundle_index.json`
labels (`EncLegacy` / `EncNew` / `NotEncrypt`).

### Installation

```shell
pip install -e .
# or
uv sync
```

Python 3.10+ required. UnityPy and Pillow install automatically.

### Usage

```shell
# Extract everything from an XAPK (texture + sprite + text; 1.2 GB → several GB, 1-3 h)
ck-downloader extract --xapk CookieRun_+Kingdom_7.9.102_APKPure.xapk

# Extract only matching resources
ck-downloader extract -x game.xapk -rt sprite --search cookie0661 gacha

# Build the index (assets + cookies + labels + dependency graph)
ck-downloader index --extract-dir Extracted

# Search
ck-downloader search cookie0661 gacha --index-dir Extracted/index

# Full download + decrypt from the DevPlay CDN (both 7.9+ and pre-7.8 manifest formats)
ck-downloader download --resource-hash Ui8B1i7Wu3oJl2ro --out cdndownload

# Filter by substring, or by a manifest file ([{key,hash,size}])
ck-downloader download -rh Ui8B1i7Wu3oJl2ro --only server/ --limit 20
ck-downloader download -rh P9Iv2I9iz3ATKzuw -bk 63ea3a57-0baf-407e-bfc3-8fc570d3f252 \
  --list restore_list.json        # pre-7.8: the BuildKey is a plaintext UUID in metadata

# Estimate the size without downloading
ck-downloader download -rh Ui8B1i7Wu3oJl2ro --dry

# Historical root: BuildKey unknown, but the index prefix can be recovered from
# archived CDN URLs (e.g. the 2022-12 root kZpeAURXJxCmnheb found via Wayback)
ck-downloader download -rh kZpeAURXJxCmnheb \
  --prefix 4934B0EB23D6CBF777950EF0B5A3160CF7DACBB3 --out hist2022
```

`download` produces: `dec/` (decrypted containers, ready for `extract_dec`),
`manifest.json` (the fetched list), `bundle_pass.json`, `report.json` (stats +
failures); `raw/` is only kept with `--keep-raw` or on decrypt failures.

#### extract options

| Option | Meaning | Default |
|---|---|---|
| `--xapk` / `-x` | XAPK path (required) | |
| `--out` / `-o` | output directory | `Extracted` |
| `--type` / `-rt` | Unity asset types: `texture sprite text audio mesh` | `texture sprite text` |
| `--search` / `-s` | keyword filter (any match) | none |
| `--limit` / `-l` | process only the first N records (testing) | none |
| `--save-dec` | also save decrypted raw containers | off |
| `--work` / `-w` | working dir for inner APK unpacking | `<out>/_work` |

#### Output layout

```
Extracted/
├── assetbundle_index.json    # 1,726 bundle Infos (labels/dependencies/files)
├── assetlinker_index.json    # GUID → asset name (1,049 entries)
├── bundles/<gpart>/CAB-*/    # PNG textures, Spine .skel/.atlas, TextAssets
├── zeml/                     # per-language strings.xml
├── fmod/                     # FMOD sound banks
├── _other/                   # undecrypted files (4, ChaCha20 scheme / server keys)
└── extract_index.json        # all records + stats
```

### Known limitations

- 2,548 of 2,552 XAPK files decrypt cleanly (ZIP CRC32 all verified, UnityFS
  all parsed by UnityPy). The remaining `EncNew` (ChaCha20) files are fully
  solved by the Phase 3 CDN pipeline via the bundle_pass secret.

### Automated sync (CI)

Devsisters **ships the full install-time asset pack inside the XAPK on every
game update**, and APKPure's `?version=latest` always points at the newest
build → **no auth, no emulator, immune to per-version breakage**.

```shell
# One command: fetch latest XAPK → decrypt → extract → index → diff vs last run
ck-downloader sync --out CKMirror --type text

# Or point at a local XAPK
ck-downloader sync --out CKMirror -x /path/to/CookieRun_x.y.z_APKPure.xapk
```

`ck-downloader sync` can also run inside your own GitHub Actions workflow
(auto-commits when the index changes).

**Update detection**: `sync` fingerprints the 2,552 `{hash, size}` pairs of
`metadata.zeson` and reports `+new / ~changed / -removed` into `state.json`.

#### CI resource estimates

| Mode | Download | Extract time | Disk |
|---|---|---|---|
| `--type text` (CI default) | 1.4 GB | ~2 min | <1 GB |
| `--type texture sprite text` (local) | 1.4 GB | ~17 min | ~4 GB |

### Device-cache ingest (the no-crack route to the 4 GB of CDN content)

The ~2.8 GB of CDN-only content (Spine animations, voices, videos, art — the
908 `NotIncludeAndroidBuild` bundles) **is downloaded by the game itself into
its phone cache**. Any Android phone with CRK installed (root not required):

```shell
# Enable USB debugging on the phone → plug into the computer
adb pull /sdcard/Android/data/com.devsisters.ck ./pulled
ck-downloader ingest --pulled-dir ./pulled --out Extracted
```

- `EncLegacy` cache files decrypt automatically with the Legacy formula
- `EncNew` files (38, ChaCha20 + server secret) are kept as-is and flagged in
  the report
- The game refreshes its cache automatically → re-run `adb pull` + `ingest`
  later for fresh content

### iOS IPA route (★ maximum coverage: the full asset set in one file)

iOS has no Play asset-pack size cap — the App Store build is a **single 3.9 GB
IPA = the complete asset set** (including the 908 bundles excluded from
Android plus CDN-only content). FairPlay only encrypts the executable; data
files are plaintext.

```shell
# One-time: create an Apple ID (free) → install ipatool → sign in (2FA once) → "purchase" (free)
ipatool auth login --email you@example.com
ipatool purchase --bundle-identifier com.devsisters.ck

# Every sync (CI-friendly):
ipatool download --bundle-identifier com.devsisters.ck --output crk.ipa --non-interactive
ck-downloader ipa --ipa-file crk.ipa --out Extracted
```

The iOS build uses the same C# encryption → the same Legacy formula decrypts it.

### Historical version archiving

The App Store keeps **every version of CRK ever published** (205+ builds,
2021 → now, 209 known builds as of 2026-12). Each version is a complete
snapshot of the game at that moment; collecting versions recovers every
replaced banner, event, limited character, and old voice line.

```shell
# Any historical version (find the version id with `ipatool list-versions`)
ipatool download --bundle-identifier com.devsisters.ck \
  --external-version-id 835650207 --output crk-835650207.ipa
```

#### The four format eras (full history of 205 builds)

| Era | Range & traits | Extraction |
|---|---|---|
| era-1 old format (early 2021) | `ck.app`, no manifest, no encryption | UnityPy directly + FMOD banks saved raw |
| era-2 zson shells (~2023 H1) | `Raw/metadata.zson` (no Legacy layer, inner password unbroken); bundles addressed by SHA1 content hash | manifest unreadable → fallback; **`Data/data.unity3d` (50 MB) and `Raw/font` are plaintext UnityFS** → textures/TextAssets/fonts all recoverable |
| era-3 zeson transition | `Raw/metadata.zeson` (Legacy layer, old salt ✓) + inner ZipCrypto **re-keyed** | manifest unreadable → same fallback (data.unity3d / font still plaintext) |
| era-4+ current format | Legacy + broken ZipCrypto password | Same pipeline as current builds; historical dedup by **manifest key names** (hashes change on every repackage) |

Three-layer dedup: `seeds/current_hashes.json` + `seeds/current_keys.json` +
the accumulated `seen_keys` pool → each historical build only extracts bundles
whose keys are unique to its era (~0–60 per build in practice). Manifests are
archived to `archive/manifests/v<id>.json`. Transient download errors retry up
to 3 times.

`scripts/batch_download.py` auto-detects the format and extracts only
version-unique content (compared against the accumulated seen-hash/name sets).

> Note: `/tmp` is often a RAM disk (tmpfs); old-format Unity extraction needs
> ~1.6 GB of scratch. Set `WORK_DIR` to a real disk, e.g. `WORK_DIR=~/ck-work`.

### Recovering older CDN roots (Wayback Machine)

DevPlay's metadata oracle only returns a `resource_hash` for 7.x and newer.
Older roots are still alive on the CDN, but their entry points can only be
recovered from records of their URLs — and the Wayback Machine's CDX index is
exactly such a record:

```shell
python3 scripts/find_roots.py --verify --known-dir <archive's p3 directory>
```

It scans all captures under `static.devscdn.com/ck/resource*`, dedupes by root,
extracts the 40-hex prefixes, diffs against known roots, verifies liveness via
`resourceKey.json`, and reads the manifest size.

Recovered and verified still-downloadable (2026-12):

| Root | Snapshot | Version line | Manifest |
|---|---|---|---|
| `kZpeAURXJxCmnheb` | 2022-12-22 | 3.11.x | 6,903 files / 9.96 GiB |
| `YNLIHxnoDe1ktRVi` | 2023-11-23 | 4.14.x | 5,616 files / 10.94 GiB |

```shell
ck-downloader download -rh kZpeAURXJxCmnheb \
  --prefix 4934B0EB23D6CBF777950EF0B5A3160CF7DACBB3 --out hist2022
```

The prefix sits right in the CDX URL (`/index/<prefix>/` or `/files/<prefix>/`).

### CDN download (Phase 3, fully working since 2026-11-22 ✅)

No DevPlay login, no emulator — the resource key is published by the CDN itself:

```python
from ck_downloader.infrastructure.cdn import (
    fetch_metadata, bundle_pass, download_entry, decrypt_resource, extract_zeson,
)
from ck_downloader.infrastructure.buildkey import extract_buildkey

# 1) The BuildKey can be derived from a new APK's global-metadata.dat (per-VERSION constant)
bk = extract_buildkey(open("global-metadata.dat", "rb").read())

# 2) The full manifest (8,000+ entries)
srv, prefix, rk, files = fetch_metadata("Ui8B1i7Wu3oJl2ro", bk)
#    prefix = "/" + SHA1upper(RK + BuildKey); zip password = SHA1upper(RK + PasswordSalt)

# 3) The current secret (for EncNew/v2)
current, previous = bundle_pass(srv, prefix, files, bk)

# 4) Download + decrypt any entry
data = download_entry(srv, prefix, files[0])
pt, kind = decrypt_resource(data, files[0]["key"], [current, previous, bk, ""])
```

Or use the CLI / standalone script (full download + decrypt, with `--list` /
`--only` filters): `ck-downloader download`, `scripts/cdn_pipeline.py`. The CLI
additionally handles pre-7.8 `metadata.json` manifests (including the bare-list
format used in 2022/2023) and accepts a known index prefix via `--prefix` for
historical roots whose BuildKey is unknown.

#### Chain summary (every step verified with live HTTP 200s)

| Step | Formula |
|---|---|
| ResourceKey | `GET {srv}/resourceKey.json` (CDN-published, e.g. `patch-data-dc6cec-23bd7b-39c076`) |
| metadata.zip | `{srv}/index/{SHA1upper(RK+BuildKey)}/metadata.zip` |
| zip password | `SHA1upper(RK + "1u05t4Obdu+YxKapFTxDZA==")` |
| download URL | `(srv + "/" + key).Replace("/files", "/files/" + prefix)` |
| bundle_pass | v2 decrypt, secret = **BuildKey**, name = `bundle_pass` |

#### EncryptStream v2 (ChaCha20 scheme) — full spec

- `dataKey = HKDF(MK, EpochSalt, "EncryptStream/v2/{secret}/Data/{gpart}", 44)`
- `schedKey = same but /Schedule/`
- Continuous region `[0, 16384)` (`.bank` = 512 KB) = data-key ChaCha20 over the
  whole span
- After that, one **64-byte window** per 16,384-byte page:
  `off = u32le(schedChacha(counter=page)[0:4]) % 16321`, decrypted with the
  data key at the absolute position; **everything outside the windows is
  plaintext**
- MK / EpochSalt are cross-version constants (hardcoded in `crypto.py`)

### License & intended use

Educational research and personal backup only. Game assets are © Devsisters.

---

<a id="繁體中文"></a>

## 繁體中文

**CookieRun: Kingdom（薑餅人王國）** 的資產下載／提取／解密工具。
架構靈感取自
[Blue-Archive-Asset-Downloader](https://github.com/ZM-Kimu/Blue-Archive-Asset-Downloader)。

| 階段 | 狀態 |
|---|---|
| **Phase 1 — extract**（純離線：XAPK/IPA → 解密 → 提取） | ✅ 可用 |
| **Phase 2 — index / search**（資產／cookie 索引） | ✅ 可用 |
| **Phase 3 — download**（CDN 全量下載＋解密） | ✅ 可用 |
| **歷史版本**（從 Wayback Machine 回收 7.x 以前的 CDN root） | ✅ 可用 |

### 背景：為什麼開源

2026-11-30，Devsisters 台灣分社解散，台灣業務收回韓國總部。對台灣玩家來說，這不是單純的
組織調整，而是陪我們玩了好幾年的在地團隊被收掉。

**所以這個專案，就是台灣玩家的報復行為。** 你關掉分社，我們就把遊戲資產的下載與解密工具
公開，讓所有人都能下載、備份、研究自己喜歡的版本。程式碼全部公開，沒有鎖、沒有邀請碼；
想留資料的人，自己留。

> 遊戲資產版權仍屬 Devsisters 所有；本專案僅供教育研究與個人備份，使用風險自負。

### 運作原理

CRK 的所有資產以 `EncryptStream`（自製串流加密）打包在 XAPK 內：

```
XAPK
└─ UnityDataAssetPack.apk
   ├─ assets/metadata.zeson              # 下載清單（雙層：Legacy 加密 ZIP + ZipCrypto 內層）
   └─ assets/android/<SHA1>.resource     # 2,552 個加密資產（1.2 GB）
```

解密（`EncryptScheme.Legacy`，從 libil2cpp.so 逆向並經 CRC 數學驗證）：

```
key = SHA512(gpart + "qjtjtqjrjd!")          # gpart = 清單 key 的 basename 去副檔名
[0, 16384):       dec = enc ^ key[x % 64]
[16384, 16400):   gap（明文）
x ≡ 0 (mod 1025), x ≥ 16400:
                  dec = ROTL8(enc ^ key[x % 64], x % 8)     # ★稀疏點 = 位元組旋轉
其他:             明文
```

資產容器三類：`ZIP`（ZipCrypto，密碼已破）／`UnityFS` v8（UnityPy 解析）／
`FMOD bank`。`metadata.zeson` 清單中每筆 `{key, hash, size}`，本地檔名 = `hash`
（SHA1）、`key` basename = gpart。每個 bundle 的加密方式標記於
`assetbundle_index.json` 的 labels（`EncLegacy` / `EncNew` / `NotEncrypt`）。

### 安裝

```shell
pip install -e .
# 或
uv sync
```

需要 Python 3.10+。UnityPy 與 Pillow 會自動安裝。

### 使用

```shell
# 從 XAPK 提取全部（texture + sprite + text；1.2GB → 數 GB，約 1-3 小時）
ck-downloader extract --xapk CookieRun_+Kingdom_7.9.102_APKPure.xapk

# 只提取特定資源
ck-downloader extract -x game.xapk -rt sprite --search cookie0661 gacha

# 建立索引（資產 + cookie + labels + 依賴圖）
ck-downloader index --extract-dir Extracted

# 搜尋
ck-downloader search cookie0661 gacha --index-dir Extracted/index

# 從 DevPlay CDN 全量下載＋解密（7.9+ 與 7.8 以前兩種清單格式都支援）
ck-downloader download --resource-hash Ui8B1i7Wu3oJl2ro --out cdndownload

# 只抓某類、或照清單檔（[{key,hash,size}]）抓
ck-downloader download -rh Ui8B1i7Wu3oJl2ro --only server/ --limit 20
ck-downloader download -rh P9Iv2I9iz3ATKzuw -bk 63ea3a57-0baf-407e-bfc3-8fc570d3f252 \
  --list restore_list.json        # 7.8 以前：BuildKey 是 metadata 裡的明文 UUID

# 先看規模不下載
ck-downloader download -rh Ui8B1i7Wu3oJl2ro --dry

# 歷史 root：BuildKey 已不可考，但 index prefix 可從封存的 CDN URL 取得
#（例：Wayback 抓到的 2022-12 root kZpeAURXJxCmnheb、2023-11 root YNLIHxnoDe1ktRVi）
ck-downloader download -rh kZpeAURXJxCmnheb \
  --prefix 4934B0EB23D6CBF777950EF0B5A3160CF7DACBB3 --out hist2022
```

`download` 的產物：`dec/`（解密後容器，可直接餵 `extract_dec`）、`manifest.json`
（這次的清單）、`bundle_pass.json`、`report.json`（統計與失敗清單）；`raw/` 只在
`--keep-raw` 或解密失敗時保留。

#### extract 參數

| 參數 | 說明 | 預設 |
|---|---|---|
| `--xapk` / `-x` | XAPK 路徑（必填） | |
| `--out` / `-o` | 輸出目錄 | `Extracted` |
| `--type` / `-rt` | Unity 資產類型：`texture sprite text audio mesh` | `texture sprite text` |
| `--search` / `-s` | 關鍵字過濾（任一符合） | 無 |
| `--limit` / `-l` | 只處理前 N 筆（測試用） | 無 |
| `--save-dec` | 另存解密後原始容器 | 關 |
| `--work` / `-w` | 內部 APK 解包工作目錄 | `<out>/_work` |

#### 輸出結構

```
Extracted/
├── assetbundle_index.json    # 1,726 bundle Infos（labels/dependencies/files）
├── assetlinker_index.json    # GUID → 資產名（1,049 筆）
├── bundles/<gpart>/CAB-*/    # PNG 貼圖、Spine .skel/.atlas、TextAsset
├── zeml/                     # 各語系 strings.xml
├── fmod/                     # FMOD 音效 bank
├── _other/                   # 未解檔案（4 個，ChaCha20 scheme、伺服器金鑰）
└── extract_index.json        # 全部記錄 + 統計
```

### 已知限制

- 2,552 檔中 2,548 個已驗證解出（ZIP 全數 CRC32 命中、UnityFS 全數 UnityPy 解析）。
  剩下的 `EncNew`（ChaCha20 scheme）由 Phase 3 的 CDN 管線以 bundle_pass secret 全解。

### 自動化同步（CI）

Devsisters **每次遊戲更新都會把完整 install-time asset pack 打進 XAPK**，而 APKPure 的
`?version=latest` 永遠指向最新版 → **免認證、免模擬器、跨版本失效免疫**。

```shell
# 一條指令完成：抓最新 XAPK → 解密 → 提取 → 索引 → 與上次 diff
ck-downloader sync --out CKMirror --type text

# 手動指定本地 XAPK
ck-downloader sync --out CKMirror -x /path/to/CookieRun_x.y.z_APKPure.xapk
```

GitHub Actions：`ck-downloader sync` 也可掛進自己的 workflow（index 有變更自動 commit）。

**更新偵測**：`sync` 對 `metadata.zeson` 的 2,552 筆 {hash, size} 做指紋比對，
輸出 `+new / ~changed / -removed`，寫入 `state.json`。

#### CI 資源估算

| 模式 | 下載 | 提取時間 | 磁碟 |
|---|---|---|---|
| `--type text`（CI 預設） | 1.4 GB | ~2 分 | <1 GB |
| `--type texture sprite text`（本機） | 1.4 GB | ~17 分 | ~4 GB |

### 裝置快取 ingest（4GB CDN 內容的無破解方案）

CDN-only 的 ~2.8GB（Spine 動畫、語音、影片、大量美術——`NotIncludeAndroidBuild`
908 bundle）**遊戲自己會下載到手機快取**。任何一台有裝 CRK 的 Android 手機
（不需要 root）：

```shell
# 手機開 USB 偵錯 → 接電腦
adb pull /sdcard/Android/data/com.devsisters.ck ./pulled
ck-downloader ingest --pulled-dir ./pulled --out Extracted
```

- 快取裡的 `EncLegacy` 檔案會用 Legacy 公式自動解密
- `EncNew`（38 檔，ChaCha20 + 伺服器 secret）保留原樣並在報告中標記
- 遊戲會自動更新快取 → 之後重跑 `adb pull` + `ingest` 即為最新

### iOS IPA 路線（★ 最大覆蓋：單檔完整資產集）

iOS 沒有 Play 資產包 1-2GB 上限——App Store 上的 CRK = **3.9GB 單一 IPA =
完整資產集**（含 Android 排除的 908 個 bundle 與 CDN-only 內容）。FairPlay
只加密執行檔，資料檔為明文。

```shell
# 一次性：建立 Apple ID（免費）→ 安裝 ipatool → 登入（2FA 一次）→ 免費「購買」
ipatool auth login --email you@example.com
ipatool purchase --bundle-identifier com.devsisters.ck

# 每次同步（可 CI）：
ipatool download --bundle-identifier com.devsisters.ck --output crk.ipa --non-interactive
ck-downloader ipa --ipa-file crk.ipa --out Extracted
```

iOS 版與 Android 用同一套 C# 加密 → 同一個 Legacy 公式直接解。

### 歷史版本批量封存

App Store 保留 CRK 上架以來的**全部版本**（2021 → 現在；2026-12 已知 209 個 build）。
每個版本 = 當時遊戲內容的完整快照；收集多個版本 = 收回所有被替換掉的 banner、活動、
限時角色與舊版語音。

```shell
# 任意歷史版本都能下載（version id 用 ipatool list-versions 查）
ipatool download --bundle-identifier com.devsisters.ck \
  --external-version-id 835650207 --output crk-835650207.ipa
```

#### 四個時代格式（205 版全史解剖）

| 時期 | 版本範圍特徵 | 提取方式 |
|---|---|---|
| era-1 舊格式（2021 初） | `ck.app`、無 manifest、無加密 | UnityPy 直接解紋理 + FMOD bank 原樣保存 |
| era-2 zson 空殼（~2023 H1） | `Raw/metadata.zson`（無 Legacy 外層，內層密碼未破解）；bundle 以 SHA1 content-hash 定址 | manifest 解不開 → fallback；**`Data/data.unity3d`（50MB）與 `Raw/font` 是明文 UnityFS** → 紋理/TextAsset/字型全可解 |
| era-3 zeson 過渡 | `Raw/metadata.zeson`（Legacy 外層舊 salt ✓）+ 內層 ZipCrypto **換過密碼** | manifest 解不開 → fallback 同上（data.unity3d / font 也是明文） |
| era-4+ 新格式（現行管線） | Legacy + 已破解 ZipCrypto 密碼 | 與現行版同一套解密管線；以 **manifest key 名稱**做歷史去重（hash 每版重打包會全變） |

去重三層：`seeds/current_hashes.json`（現行版 hash）＋ `seeds/current_keys.json`
（現行版 key 名稱）＋ state 累積的 `seen_keys` 池 → 每個歷史新格式版只提取
「該時代獨有 key」的 bundle（實測每版 ~0~60 個，秒級裁決）；manifest 全量也封存為
`archive/manifests/v<id>.json`。下載類暫時錯誤（CDN artwork）自動重試最多 3 次。

腳本 `scripts/batch_download.py` 會自動判斷格式，並且**只提取該版本獨有的內容**
（跟「累積已見 hash/名稱集合」比對），不會重複封存。

> 注意：/tmp 常見是 RAM 磁碟（tmpfs），舊格式解 Unity 需 ~1.6GB 暫存；
> 本機跑請設 `WORK_DIR` 指到實體磁碟，例如 `WORK_DIR=~/ck-work`。

### 找回更早的 CDN root（Wayback）

DevPlay 的 metadata oracle 只保留 7.x 以後的 `resource_hash`；更早的 root 其實還活在
CDN 上，但入口只能從「URL 被記錄過的地方」回收。Wayback 的 CDX 索引就是這種紀錄：

```shell
python3 scripts/find_roots.py --verify --known-dir <歷史庫的 p3 目錄>
```

它會掃 `static.devscdn.com/ck/resource*` 的所有擷取、依 root 去重、抽出 40-hex prefix、
比對已知 root，並用 `resourceKey.json` 驗證存活、順便讀清單筆數。

已回收並實測可下載（2026-12）：

| root | 快照 | 版本線 | 清單 |
|---|---|---|---|
| `kZpeAURXJxCmnheb` | 2022-12-22 | 3.11.x | 6,903 檔／9.96 GiB |
| `YNLIHxnoDe1ktRVi` | 2023-11-23 | 4.14.x | 5,616 檔／10.94 GiB |

```shell
ck-downloader download -rh kZpeAURXJxCmnheb \
  --prefix 4934B0EB23D6CBF777950EF0B5A3160CF7DACBB3 --out hist2022
```

prefix 就在 CDX 的 URL 裡（`/index/<prefix>/` 或 `/files/<prefix>/`）。

### CDN 下載（Phase 3，2026-11-22 全鏈打通 ✅）

不需要 DevPlay 登入、不需要模擬器——資源金鑰由 CDN 自己發布：

```python
from ck_downloader.infrastructure.cdn import (
    fetch_metadata, bundle_pass, download_entry, decrypt_resource, extract_zeson,
)
from ck_downloader.infrastructure.buildkey import extract_buildkey

# 1) BuildKey 可從新 APK 的 global-metadata.dat 自動推導（per-VERSION 常數）
bk = extract_buildkey(open("global-metadata.dat", "rb").read())

# 2) 全量清單（8,000+ 條）
srv, prefix, rk, files = fetch_metadata("Ui8B1i7Wu3oJl2ro", bk)
#    prefix = "/" + SHA1upper(RK + BuildKey)；zip 密碼 = SHA1upper(RK + PasswordSalt)

# 3) current secret（EncNew/v2 用）
current, previous = bundle_pass(srv, prefix, files, bk)

# 4) 下載＋解密任一條目
data = download_entry(srv, prefix, files[0])
pt, kind = decrypt_resource(data, files[0]["key"], [current, previous, bk, ""])
```

或用 CLI／獨立腳本（全量下載＋解密，支援 `--list`／`--only` 過濾）：
`ck-downloader download`、`scripts/cdn_pipeline.py`。CLI 版另外會自動處理 7.8 以前的
`metadata.json` 清單（含 2022/2023 那種「裸陣列」格式），以及用 `--prefix` 直接吃已知的
index prefix（舊 root 的 BuildKey 不可考時）。

#### 鏈條摘要（全部實測 200）

| 步驟 | 公式 |
|---|---|
| ResourceKey | `GET {srv}/resourceKey.json`（CDN 自發布，e.g. `patch-data-dc6cec-23bd7b-39c076`） |
| metadata.zip | `{srv}/index/{SHA1upper(RK+BuildKey)}/metadata.zip` |
| zip 密碼 | `SHA1upper(RK + "1u05t4Obdu+YxKapFTxDZA==")` |
| 下載 URL | `(srv + "/" + key).Replace("/files", "/files/" + prefix)` |
| bundle_pass | v2 解密，secret=**BuildKey**、name=`bundle_pass` |

#### EncryptStream v2（ChaCha20 scheme）完整規格

- `dataKey = HKDF(MK, EpochSalt, "EncryptStream/v2/{secret}/Data/{gpart}", 44)`
- `schedKey = 同上但 /Schedule/`
- 連續區 `[0, 16384)`（`.bank`=512KB）＝data ChaCha20 全段
- 之後每 16384 頁一個 **64B 視窗**：`off = u32le(schedChacha(counter=page)[0:4]) % 16321`，
  視窗用 dataKey 在絕對位置解密；**頁外其餘 bytes＝明文**
- MK/EpochSalt 為跨版本常數（已寫死在 `crypto.py`）

### 授權與用途

僅供教育研究與個人備份用途。遊戲資產版權歸 Devsisters 所有。
