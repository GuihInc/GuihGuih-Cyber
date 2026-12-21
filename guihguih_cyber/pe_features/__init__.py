"""EMBER feature version 3 extraction for Windows PE files (vendored, see features.py for provenance)."""

from .features import PEFeatureExtractor

FEATURE_VERSION = "ember2024-v3-noauthenticode"

__all__ = ["FEATURE_VERSION", "PEFeatureExtractor"]
