"""DevPlay CDN download chain (fully reversed 2026-11-22, all steps verified 200).

Chain:
  1. ResourceKey  = GET {srv}/resourceKey.json            (bare JSON string)
  2. metadata.zip = GET {srv}/index/{SHA1upper(RK+BuildKey)}/metadata.zip
                    ZipCrypto password = SHA1upper(RK + ZIP_PW_SALT)
  3. bundle_pass  = v2 decrypt (secret=BuildKey, name='bundle_pass')
                    -> {"current": ..., "previous": ...}
  4. download URL = (srv + '/' + key).Replace('/files', '/files/' + SHA1upper(RK+BK))
  5. decrypt      = v2 (secrets=[current, previous, buildKey, '']) or legacy

{srv} = https://static.devscdn.com/ck/resource/{resource_hash}
"""
from __future__ import annotations

import contextlib
import email.message
import hashlib
import io
import json
import random
import threading
import time
import urllib.error
import urllib.parse
import zipfile

import requests
from requests.adapters import HTTPAdapter

from .crypto import EPOCH_SALT, MK_DEFAULT, ZIP_PASSWORD, decrypt_legacy, decrypt_v2, gpart_of, sniff_container

SRV_TPL = "https://{host}/ck/resource/{rh}"
CDN_HOST = "static.devscdn.com"
ZIP_PW_SALT = "1u05t4Obdu+YxKapFTxDZA=="
BUILDKEY_165 = "bda24e6c-a05c-4687-b82e-39d886b5d3fa"   # 1.6.5 / 7.11 family (per-VERSION)
USER_AGENT = "UnityWebRequest/1.0"
RETRYABLE_STATUS = {408, 429, 500, 502, 503, 504}

_LOCAL = threading.local()


def _new_session(pool_size: int = 16) -> requests.Session:
    s = requests.Session()
    s.headers.update({"User-Agent": USER_AGENT})
    adapter = HTTPAdapter(pool_connections=pool_size, pool_maxsize=pool_size)
    s.mount("https://", adapter)
    s.mount("http://", adapter)
    return s


def _active_session() -> tuple[requests.Session, int]:
    sess = getattr(_LOCAL, "session", None)
    retries = getattr(_LOCAL, "retries", 3)
    if sess is None:
        sess = _new_session(16)
        _LOCAL.session = sess
    return sess, retries


@contextlib.contextmanager
def download_session(jobs: int = 8, retries: int = 3):
    """Configure thread-local HTTP connection pooling and retry policy for worker threads."""
    prev_sess = getattr(_LOCAL, "session", None)
    prev_retries = getattr(_LOCAL, "retries", 3)
    pool_size = max(16, jobs * 2)
    shared = _new_session(pool_size=pool_size)
    _LOCAL.session = shared
    _LOCAL.retries = max(0, retries)
    try:
        yield shared
    finally:
        shared.close()
        _LOCAL.session = prev_sess
        _LOCAL.retries = prev_retries


def _to_http_error(url: str, resp: requests.Response) -> urllib.error.HTTPError:
    hdrs = email.message.Message()
    for k, v in resp.headers.items():
        hdrs[k] = v
    return urllib.error.HTTPError(url, resp.status_code, resp.reason or str(resp.status_code), hdrs, None)


def srv_for(resource_hash: str, host: str | None = None) -> str:
    """CDN base URL. Some pre-launch roots exist only on static-stg.devscdn.com."""
    return SRV_TPL.format(host=host or CDN_HOST, rh=resource_hash)


def http_get(url: str, timeout: int = 60, *, retries: int | None = None) -> bytes:
    """GET bytes with connection pooling and exponential-backoff retries on transient failures."""
    sess, default_retries = _active_session()
    max_retries = default_retries if retries is None else max(0, retries)
    last_exc: Exception | None = None
    for attempt in range(max_retries + 1):
        try:
            resp = sess.get(url, timeout=timeout)
            if 200 <= resp.status_code < 300:
                return resp.content
            err = _to_http_error(url, resp)
            if resp.status_code not in RETRYABLE_STATUS or attempt >= max_retries:
                raise err
            last_exc = err
        except urllib.error.HTTPError:
            raise
        except requests.RequestException as exc:
            last_exc = exc
            if attempt >= max_retries:
                raise
        delay = min(15.0, 0.5 * (2**attempt)) + random.uniform(0.0, 0.25)
        time.sleep(delay)
    assert last_exc is not None
    raise last_exc


def quote_url(url: str) -> str:
    """Escape characters (spaces etc.) that http.client rejects but the CDN serves."""
    return urllib.parse.quote(url, safe="/:%?=&")


def sha1u(b: bytes) -> str:
    return hashlib.sha1(b).hexdigest().upper()


def resource_key(resource_hash: str, host: str | None = None) -> str:
    """ResourceKey; 2021 roots keep it one level down, at {srv}/index/resourceKey.json."""
    srv = srv_for(resource_hash, host)
    try:
        return json.loads(http_get(f"{srv}/resourceKey.json").decode())
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
        return json.loads(http_get(f"{srv}/index/resourceKey.json").decode())


def fetch_manifest(
    resource_hash: str,
    build_key: str | None = BUILDKEY_165,
    prefix: str | None = None,
    host: str | None = None,
) -> dict:
    """Fetch a version's file list, for all CDN eras.

    7.9+  : index/{prefix}/metadata.zip  (ZipCrypto, password = SHA1upper(RK+salt))
    <=7.8 : index/{prefix}/metadata.json (plaintext; BuildKey is a literal UUID)
    2021  : index/metadata.json          (plaintext; no BuildKey, no file token, era "2021")

    Returns {"srv", "prefix", "resource_key", "files", "era", "source"}.
    """
    srv = srv_for(resource_hash, host)
    build_key = build_key or BUILDKEY_165
    if prefix is not None:
        p = prefix.strip("/")
        prefix = "/" + p if p else ""
        rk = ""
    else:
        rk = resource_key(resource_hash, host)
        prefix = "/" + sha1u((rk + build_key).encode())
    try:
        zbytes = http_get(f"{srv}/index{prefix}/metadata.zip")
    except urllib.error.HTTPError as e:
        if e.code != 404:
            raise
        try:
            raw = http_get(f"{srv}/index{prefix}/metadata.json")
        except urllib.error.HTTPError as e2:
            if e2.code != 404:
                raise
            raw = http_get(f"{srv}/index/metadata.json")
            prefix = ""
        meta = json.loads(raw.decode())
        files = meta["files"] if isinstance(meta, dict) else meta
        return {
            "srv": srv,
            "prefix": prefix,
            "resource_key": rk,
            "files": files,
            "era": "2021" if not prefix else "legacy-json",
            "source": "metadata.json",
        }
    pw = sha1u((rk + ZIP_PW_SALT).encode())
    zz = zipfile.ZipFile(io.BytesIO(zbytes))
    meta = json.loads(zz.read(zz.namelist()[0], pwd=pw.encode()))
    return {
        "srv": srv,
        "prefix": prefix,
        "resource_key": rk,
        "files": meta["files"],
        "era": "zip",
        "source": "metadata.zip",
    }


def fetch_metadata(resource_hash: str, build_key: str = BUILDKEY_165, host: str | None = None):
    """Return (srv, prefix, resource_key, files)."""
    m = fetch_manifest(resource_hash, build_key, host=host)
    return m["srv"], m["prefix"], m["resource_key"], m["files"]


def bundle_pass(
    srv: str,
    prefix: str,
    files: list,
    build_key: str = BUILDKEY_165,
    mk: bytes = MK_DEFAULT,
    salt: bytes = EPOCH_SALT,
):
    """Fetch + decrypt bundle_pass.zson -> (current, previous)."""
    bp = next(e for e in files if e["key"].endswith("/bundle_pass.zson"))
    data = http_get(quote_url((srv + "/" + bp["key"]).replace("/files", "/files" + prefix, 1)))
    pt = decrypt_v2(data, build_key, "bundle_pass", mk, salt)
    d = json.loads(pt)
    return d["current"], d.get("previous", "")


def download_entry(srv: str, prefix: str, entry: dict) -> bytes:
    url = (srv + "/" + entry["key"]).replace("/files", "/files" + prefix, 1)
    return http_get(quote_url(url))


def decrypt_resource(
    data: bytes,
    key: str,
    secrets: list,
    mk: bytes = MK_DEFAULT,
    salt: bytes = EPOCH_SALT,
):
    """Try plaintext -> v2(each secret) -> legacy. Return (bytes, kind) or (None, None)."""
    stem = gpart_of(key)
    kind = sniff_container(data)
    if kind is not None:
        return data, kind
    for sec in secrets:
        cand = decrypt_v2(data, sec, stem, mk, salt)
        kind = sniff_container(cand)
        if kind:
            return cand, kind
    cand = decrypt_legacy(data, stem)
    kind = sniff_container(cand)
    if kind:
        return cand, kind
    return None, None


def extract_zeson(pt: bytes) -> dict:
    """zeson/zson zip -> {name: inner_bytes} (auto ZipCrypto)."""
    zz = zipfile.ZipFile(io.BytesIO(pt))
    out = {}
    for nm in zz.namelist():
        info = zz.getinfo(nm)
        inner = zz.read(nm, pwd=ZIP_PASSWORD) if info.flag_bits & 1 else zz.read(nm)
        out[nm] = inner
    return out
