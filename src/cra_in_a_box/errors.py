"""Failure modes, one per obligation that can fail.

Article 14 gives you 24 hours to say *what* happened. A toolchain that fails
with a generic exception cannot help you meet that deadline, because the first
hour goes into working out which obligation was breached.
"""

from __future__ import annotations


class CraError(Exception):
    code = "cra_error"


class ConfigurationError(CraError):
    code = "configuration_error"


class SignatureInvalid(CraError):
    code = "signature_invalid"


class SbomInvalid(CraError):
    code = "sbom_invalid"


class VexInvalid(CraError):
    code = "vex_invalid"


class UpdateRejected(CraError):
    """An update was refused on the device side."""

    code = "update_rejected"


class RollbackAttempt(UpdateRejected):
    """An update would lower the security version counter."""

    code = "rollback_attempt"


class ReportingSequenceError(CraError):
    """Article 14 stages were filed out of order, or twice."""

    code = "reporting_sequence_error"


class DeadlineBreached(CraError):
    code = "deadline_breached"


class SupportPeriodError(CraError):
    """Article 13(8): the support period is absent or shorter than required."""

    code = "support_period_error"
