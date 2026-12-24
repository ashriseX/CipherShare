"""Somebody else's public key, as kept in the key store."""
from dataclasses import dataclass

from .public_key import PublicKey


@dataclass(frozen=True)
class Contact:
    """A saved public key and whether its fingerprint has been confirmed with
    its owner (by voice or in person)."""

    public: PublicKey
    verified: bool = False
