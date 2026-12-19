"""CRK encryption eras, canonical key/password rules, and pure version/naming predicates."""
from __future__ import annotations

import hashlib

# --------------------------------------------------------------------------- #
# CDN & packaging eras
# --------------------------------------------------------------------------- #

ERA_2021 = "2021"
ERA_LEGACY_JSON = "legacy-json"
ERA_ZIP = "zip"

CDN_HOST_PROD = "static.devscdn.com"
CDN_HOST_STAGING = "static-stg.devscdn.com"

# --------------------------------------------------------------------------- #
# Canonical cryptographic constants (single source of truth)
# --------------------------------------------------------------------------- #

LEGACY_SALT = b"qjtjtqjrjd!"
MK_DEFAULT = bytes.fromhex("73a345be1285412550fdffe182247cc4d95478f6fb6aa47556cc9c0ae5f32d58")
EPOCH_SALT = bytes.fromhex("96289932d7d420186eef6f25362e40ca")

# ZipCrypto inner passwords: classic <=3.0 builds vs 3.1+ default
CLASSIC_ZIP_PASSWORD = b"Kookie0551"
ZIP_PASSWORD = b"6yC&Gq#HgmbQ6JQ6CktijiJK9?SjM!K8!zrd$trDc4"

ZIP_PW_SALT = "1u05t4Obdu+YxKapFTxDZA=="
BUILDKEY_165 = "bda24e6c-a05c-4687-b82e-39d886b5d3fa"  # 1.6.5 / 7.11 family
DEFAULT_RESOURCE_KEY_711 = "patch-data-dc6cec-23bd7b-39c076"

_ZEML_MULTI_LANG_PREFIXES = ("zh-Hant", "zh-Hans", "pt-BR", "es-419")


# --------------------------------------------------------------------------- #
# Pure era & identity rules
# --------------------------------------------------------------------------- #


def is_encrypted_era(era: str | None) -> bool:
    """2021 roots contain only plaintext assets; later eras encrypt payloads."""
    return era != ERA_2021


def uses_bundle_pass(era: str | None) -> bool:
    """Only 7.9+ (`zip` era) manifests carry bundle_pass.zson for EncryptStream v2."""
    return era not in (ERA_LEGACY_JSON, ERA_2021)


def zip_password_candidates(
    *,
    preferred: bytes | None = None,
    classic_first: bool = True,
) -> tuple[bytes, ...]:
    """Return deduplicated ZipCrypto password candidates in priority order."""
    order = (
        (CLASSIC_ZIP_PASSWORD, ZIP_PASSWORD)
        if classic_first
        else (ZIP_PASSWORD, CLASSIC_ZIP_PASSWORD)
    )
    if preferred is not None:
        return tuple(dict.fromkeys((preferred, *order)))
    return order


def patchset_zip_password(resource_key: str = DEFAULT_RESOURCE_KEY_711) -> bytes:
    """ZipCrypto password used by PatchBinarySet* archives."""
    return hashlib.sha1((resource_key + ZIP_PW_SALT).encode("utf-8")).hexdigest().upper().encode("ascii")


def platform_of_version(version: str) -> str:
    """CRK patch numbers normally end in 1 on iOS and 2 on Android."""
    return "android" if version.rsplit(".", 1)[-1].endswith("2") else "ios"


def gpart_of(encrypt_path: str) -> str:
    """Path.GetFileNameWithoutExtension equivalent used as EncryptStream gpart."""
    base = encrypt_path.replace("\\", "/").rsplit("/", 1)[-1]
    return base.rsplit(".", 1)[0] if "." in base else base


def is_uuid36(b: bytes) -> bool:
    """Return True when `b` is a lowercase 36-byte ASCII UUID string."""
    try:
        s = b.decode("ascii")
    except UnicodeDecodeError:
        return False
    return (
        len(s) == 36
        and all(c in "0123456789abcdef-" for c in s)
        and s[8] == s[13] == s[18] == s[23] == "-"
    )


def split_zeml_name(gpart: str) -> tuple[str, str, str]:
    """Split `<lang>_<category>_<id>` localization gpart into (lang, category, id)."""
    parts = gpart.split("_", 2)
    if len(parts) >= 3 and (len(parts[0]) == 2 or parts[0] in _ZEML_MULTI_LANG_PREFIXES):
        return parts[0], parts[1], parts[2]
    if len(parts) == 2:
        return parts[0], parts[1], ""
    return "", gpart, ""
