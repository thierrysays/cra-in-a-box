"""cra-in-a-box — the Cyber Resilience Act chain, end to end, offline.

SBOM → VEX → scan → Article 14 reporting → signed update → Annex VII pack.

The organising fact is a date: **11 September 2026**, when the Article 14
reporting obligations begin to apply. Full application follows on 11 December
2027. Between those two dates a manufacturer must be able to answer, within
twenty-four hours of becoming aware, which products are affected by an actively
exploited vulnerability and who has been told — which is an inventory problem,
a triage problem, and a clock problem before it is a security problem.
"""

__version__ = "0.1.0"

from .canonical import (
    SigningKey,
    canonical_bytes,
    digest,
    digest_bytes,
    digest_file,
    sign_document,
    verify_document,
)
from .clock import FrozenClock, SystemClock, iso, parse_iso
from .errors import (
    ConfigurationError,
    CraError,
    DeadlineBreached,
    ReportingSequenceError,
    RollbackAttempt,
    SbomInvalid,
    SignatureInvalid,
    SupportPeriodError,
    UpdateRejected,
    VexInvalid,
)

__all__ = [
    "__version__",
    "SigningKey", "canonical_bytes", "digest", "digest_bytes", "digest_file",
    "sign_document", "verify_document",
    "FrozenClock", "SystemClock", "iso", "parse_iso",
    "ConfigurationError", "CraError", "DeadlineBreached",
    "ReportingSequenceError", "RollbackAttempt", "SbomInvalid",
    "SignatureInvalid", "SupportPeriodError", "UpdateRejected", "VexInvalid",
]
