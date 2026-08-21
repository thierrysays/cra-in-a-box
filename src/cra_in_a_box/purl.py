"""Package URL handling.

One function, in its own module, because both the SBOM builder and the scanner
need it and neither should import the other. Getting this wrong is not cosmetic:
if a component's identity includes its version, then every version bump looks
like one component removed and a different one added, and the diff between two
firmware builds — the artefact you reach for during an incident — becomes
unreadable.
"""

from __future__ import annotations


def purl_base(purl: str) -> str:
    """Strip version, qualifiers, and subpath.

    ``pkg:deb/debian/openssl@3.0.11?arch=arm64#sub`` → ``pkg:deb/debian/openssl``
    """
    return purl.split("@", 1)[0].split("?", 1)[0].split("#", 1)[0]
