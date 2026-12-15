"""Public version catalog and known historical DevPlay CDN roots.

Every entry here comes from public client releases, Wayback Machine CDX records,
or public registry endpoints (2020-2026, up through 7.11.202).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class CatalogEntry:
    version: str
    resource_hash: str
    era: str  # "2021" | "legacy-json" | "zip"
    build_key: str | None = None
    prefix: str | None = None
    cdn_host: str = "static.devscdn.com"
    platform: str = "ios"
    source: str = "public"
    aliases: tuple[str, ...] = ()
    notes: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["aliases"] = list(self.aliases)
        return d


# Per-version-line BuildKeys for 7.0 - 7.11 (shared across patches in each line,
# except 7.7.501 which rotated its BuildKey).
LINE_BUILDKEYS: dict[str, str] = {
    "7.0": "63ea3a57-0baf-407e-bfc3-8fc570d3f252",
    "7.1": "8d1a6d54-9cdf-405e-9864-32e156ad7ee6",
    "7.2": "47c1397b-06c7-4985-8530-364744f3f2de",
    "7.3": "cea73458-0234-4b63-b07d-92f655647ced",
    "7.4": "a5255c64-b6a7-462b-bbe8-f07ade47cada",
    "7.5": "a65823c2-d04d-47e0-96e6-abf29228b0c3",
    "7.6": "aabbed40-4214-46f8-94db-e7d44d0c932c",
    "7.7": "6cabaee3-0d62-458c-84f6-4f35a41330c3",
    "7.8": "dcd4dc86-64ad-4c37-9570-b5a6dc882505",
    "7.9": "de5c33f6-3fa3-4f8a-aa2f-159017d7dc52",
    "7.10": "fff4611e-0cfc-4f6b-a39a-6436e0292ce1",
    "7.11": "bda24e6c-a05c-4687-b82e-39d886b5d3fa",
}

BUILDKEY_OVERRIDES: dict[str, str] = {
    "7.7.501": "43af76e3-0f70-4c05-b451-1a7a9770938d",
    "7.7.502": "43af76e3-0f70-4c05-b451-1a7a9770938d",
}

# Verified public & archived roots ordered chronologically.
CATALOG: tuple[CatalogEntry, ...] = (
    CatalogEntry(
        version="0.1.8",
        resource_hash="McWvwz9QOAmcz10p",
        era="2021",
        prefix="",
        cdn_host="static.devscdn.com",
        platform="android",
        source="qa-registry",
        notes="2020 CBT pre-launch build; token-less, unencrypted",
    ),
    CatalogEntry(
        version="0.2.1",
        resource_hash="C1KZLIkmHfV8Oi4O",
        era="2021",
        prefix="",
        cdn_host="static-stg.devscdn.com",
        platform="android",
        source="qa-registry",
        notes="2020 CBT pre-launch build; staging CDN only",
    ),
    CatalogEntry(
        version="0.2.2",
        resource_hash="VFv10SBodCyXqbcd",
        era="2021",
        prefix="",
        cdn_host="static-stg.devscdn.com",
        platform="ios",
        source="qa-registry",
        notes="2020 CBT pre-launch build; staging CDN only",
    ),
    CatalogEntry(
        version="1.0.2",
        resource_hash="vBoLX7sIzH5kCeVa",
        era="2021",
        prefix="",
        cdn_host="static-stg.devscdn.com",
        platform="android",
        source="qa-registry",
        aliases=("2020",),
        notes="2020-12 pre-launch 1.0 line; staging CDN only",
    ),
    CatalogEntry(
        version="1.1.31",
        resource_hash="b8K2pap1iKrlRREb",
        era="2021",
        prefix="",
        cdn_host="static.devscdn.com",
        platform="ios",
        source="qa-registry",
        aliases=("2021", "launch"),
        notes="2021-01-22 global launch build; token-less, unencrypted",
    ),
    CatalogEntry(
        version="3.11.x",
        resource_hash="kZpeAURXJxCmnheb",
        era="legacy-json",
        prefix="/4934B0EB23D6CBF777950EF0B5A3160CF7DACBB3",
        cdn_host="static.devscdn.com",
        platform="ios",
        source="wayback-cdx",
        aliases=("3.11", "2022"),
        notes="2022-12 Wayback-recovered pre-7.x root",
    ),
    CatalogEntry(
        version="4.14.x",
        resource_hash="YNLIHxnoDe1ktRVi",
        era="legacy-json",
        prefix="/E3F251F34D6DCB4FDB80C458C744C2BFAD547FF6",
        cdn_host="static.devscdn.com",
        platform="ios",
        source="wayback-cdx",
        aliases=("4.14", "2023"),
        notes="2023-11 Wayback-recovered pre-7.x root",
    ),
    CatalogEntry(version="7.0.001", resource_hash="P9Iv2I9iz3ATKzuw", era="legacy-json", build_key=LINE_BUILDKEYS["7.0"], aliases=("7.0",)),
    CatalogEntry(version="7.0.101", resource_hash="NH1hMW4yq2TByvH8", era="legacy-json", build_key=LINE_BUILDKEYS["7.0"]),
    CatalogEntry(version="7.0.201", resource_hash="21mDJLc6Ed65timn", era="legacy-json", build_key=LINE_BUILDKEYS["7.0"]),
    CatalogEntry(version="7.0.302", resource_hash="DRHpzfpHeORrS2Bk", era="legacy-json", build_key=LINE_BUILDKEYS["7.0"], platform="android", source="qa-registry"),
    CatalogEntry(version="7.1.001", resource_hash="WAAS2nGpVJFsF6Jw", era="legacy-json", build_key=LINE_BUILDKEYS["7.1"]),
    CatalogEntry(version="7.1.101", resource_hash="1WZavJ3E0JZvvgAt", era="legacy-json", build_key=LINE_BUILDKEYS["7.1"]),
    CatalogEntry(version="7.1.201", resource_hash="LSEYxeeKq51fFRZy", era="legacy-json", build_key=LINE_BUILDKEYS["7.1"], aliases=("7.1",)),
    CatalogEntry(version="7.2.001", resource_hash="wHiLL0kGnDkoftL1", era="legacy-json", build_key=LINE_BUILDKEYS["7.2"], aliases=("7.2",)),
    CatalogEntry(version="7.3.001", resource_hash="7A9Au0GantUnFWNJ", era="legacy-json", build_key=LINE_BUILDKEYS["7.3"]),
    CatalogEntry(version="7.3.101", resource_hash="KvHuYXjuJkh3e4xA", era="legacy-json", build_key=LINE_BUILDKEYS["7.3"], aliases=("7.3",)),
    CatalogEntry(version="7.4.001", resource_hash="rzWxg3POX9YGxfmg", era="legacy-json", build_key=LINE_BUILDKEYS["7.4"]),
    CatalogEntry(version="7.4.002", resource_hash="FaQOwFuw5gdYRVET", era="legacy-json", build_key=LINE_BUILDKEYS["7.4"], platform="android"),
    CatalogEntry(version="7.4.201", resource_hash="GTGQjFByMK2BZvzo", era="legacy-json", build_key=LINE_BUILDKEYS["7.4"]),
    CatalogEntry(version="7.4.301", resource_hash="8BvzDSL5fQdmG2JI", era="legacy-json", build_key=LINE_BUILDKEYS["7.4"], aliases=("7.4",)),
    CatalogEntry(version="7.5.001", resource_hash="nHzAnDPMVINDX3hW", era="legacy-json", build_key=LINE_BUILDKEYS["7.5"], source="prod-registry-unreleased"),
    CatalogEntry(version="7.5.101", resource_hash="NGb1fywk30oXp3r9", era="legacy-json", build_key=LINE_BUILDKEYS["7.5"]),
    CatalogEntry(version="7.5.201", resource_hash="MLnTnBIjiSkwsOU5", era="legacy-json", build_key=LINE_BUILDKEYS["7.5"]),
    CatalogEntry(version="7.5.301", resource_hash="LFcR2vuuWeGbK6ma", era="legacy-json", build_key=LINE_BUILDKEYS["7.5"]),
    CatalogEntry(version="7.5.401", resource_hash="vEPFOHMZd1h2jIPP", era="legacy-json", build_key=LINE_BUILDKEYS["7.5"], aliases=("7.5",)),
    CatalogEntry(version="7.6.001", resource_hash="i3p0FF0Pu9XxfyJX", era="legacy-json", build_key=LINE_BUILDKEYS["7.6"]),
    CatalogEntry(version="7.6.101", resource_hash="r9nTlcMlFkEt6d2y", era="legacy-json", build_key=LINE_BUILDKEYS["7.6"]),
    CatalogEntry(version="7.6.201", resource_hash="eTWjR60vjsiqmniV", era="legacy-json", build_key=LINE_BUILDKEYS["7.6"], aliases=("7.6",)),
    CatalogEntry(version="7.7.001", resource_hash="bKHP6laDxZqEFJCL", era="legacy-json", build_key=LINE_BUILDKEYS["7.7"], source="prod-registry-unreleased"),
    CatalogEntry(version="7.7.201", resource_hash="WbqdShTsltTgaQq3", era="legacy-json", build_key=LINE_BUILDKEYS["7.7"]),
    CatalogEntry(version="7.7.301", resource_hash="WbqdShTsltTgaQq3", era="legacy-json", build_key=LINE_BUILDKEYS["7.7"]),
    CatalogEntry(version="7.7.401", resource_hash="PSYpt8zF7Jrc4gxt", era="legacy-json", build_key=LINE_BUILDKEYS["7.7"], source="prod-registry-unreleased"),
    CatalogEntry(version="7.7.501", resource_hash="l6QEtDFfdmifJszr", era="legacy-json", build_key=BUILDKEY_OVERRIDES["7.7.501"], aliases=("7.7",)),
    CatalogEntry(version="7.8.001", resource_hash="Klh7Rj2BEQfWWRxV", era="legacy-json", build_key=LINE_BUILDKEYS["7.8"], aliases=("7.8",)),
    CatalogEntry(version="7.9.001", resource_hash="JXCVge69t4XkbcW7", era="zip", build_key=LINE_BUILDKEYS["7.9"]),
    CatalogEntry(version="7.9.101", resource_hash="MVVauiRBMCNE0lJd", era="zip", build_key=LINE_BUILDKEYS["7.9"], aliases=("7.9", "7.9.102")),
    CatalogEntry(version="7.10.001", resource_hash="UuWxlX6KhKpab08W", era="zip", build_key=LINE_BUILDKEYS["7.10"]),
    CatalogEntry(version="7.10.101", resource_hash="1QsSl0A6Q4EWE2Pp", era="zip", build_key=LINE_BUILDKEYS["7.10"], aliases=("7.10", "7.10.102")),
    CatalogEntry(version="7.11.101", resource_hash="YH3DQIZOlD9lemg0", era="zip", build_key=LINE_BUILDKEYS["7.11"], aliases=("7.11.102",)),
    CatalogEntry(version="7.11.201", resource_hash="WUWsm4XNWR8Ltspj", era="zip", build_key=LINE_BUILDKEYS["7.11"]),
    CatalogEntry(version="7.11.202", resource_hash="w76yP7voHX1E6yxO", era="zip", build_key=LINE_BUILDKEYS["7.11"], platform="android", aliases=("7.11", "latest")),
)


def guess_buildkey(version: str | None) -> str | None:
    """Return the known BuildKey for a version or major.minor line, if known."""
    if not version:
        return None
    v = version.strip()
    if v in BUILDKEY_OVERRIDES:
        return BUILDKEY_OVERRIDES[v]
    parts = v.split(".")
    if len(parts) >= 2:
        line = f"{parts[0]}.{parts[1]}"
        if line in LINE_BUILDKEYS:
            return LINE_BUILDKEYS[line]
    return None


def resolve_catalog(target: str) -> CatalogEntry | None:
    """Look up a catalog entry by exact version, alias (e.g. 'latest', '2021'), or resource_hash."""
    t = target.strip()
    tl = t.lower()
    for e in reversed(CATALOG):
        if e.version.lower() == tl or tl in tuple(a.lower() for a in e.aliases) or e.resource_hash == t:
            return e
    return None


def list_catalog(*, era: str | None = None) -> list[CatalogEntry]:
    if era is None:
        return list(CATALOG)
    return [e for e in CATALOG if e.era == era]
