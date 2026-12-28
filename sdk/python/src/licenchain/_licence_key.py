"""Canonical licence identity ``<chainId>:<contract lower-case>:<tokenId decimal>`` and log-safe fingerprints."""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

_KEY = re.compile(r"([1-9][0-9]{0,14}):(0x[0-9a-fA-F]{40}):(0|[1-9][0-9]{0,77})")
_UINT256_MAX = (1 << 256) - 1


@dataclass(frozen=True)
class LicenceKeyParts:
    key: str
    chain_id: int
    contract_address: str
    token_id: str


def parse_licence_key(value: object) -> LicenceKeyParts | None:
    """Parses and canonicalises a licence key; ``None`` when it is not a valid canonical identity."""
    if not isinstance(value, str) or len(value) > 200:
        return None
    match = _KEY.fullmatch(value)
    if not match or int(match.group(3)) > _UINT256_MAX:
        return None
    chain_id, contract, token = int(match.group(1)), match.group(2).lower(), match.group(3)
    return LicenceKeyParts(f"{chain_id}:{contract}:{token}", chain_id, contract, token)


def licence_fingerprint(licence_key: str) -> str:
    """First 12 hex characters of the key's SHA-256: correlate logs without logging the key."""
    return hashlib.sha256(licence_key.encode("utf-8")).hexdigest()[:12]
