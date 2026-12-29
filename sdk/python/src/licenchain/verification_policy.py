"""Opt-in verification hardening that cannot weaken the mandatory Seller API checks."""
from __future__ import annotations

from dataclasses import dataclass

from ._http import LicenChainConfigError


@dataclass(frozen=True)
class VerificationPolicy:
    """Compatible defaults are bounded by the SDK's original 120s age and 60s future-skew limits.

    Strict JSON rejects duplicate object properties, unknown response fields and invalid UTF-8. Requiring dates
    or trusted identity fields is opt-in: legacy/open-ended licences and minimal trusted expectations are otherwise
    supported. Per-call policies can tighten a configured client policy, never relax it.
    """
    max_response_age_seconds: int = 120
    max_future_skew_seconds: int = 60
    require_validity_dates: bool = False
    strict_json: bool = False
    require_expected_identity_fields: bool = False

    def __post_init__(self) -> None:
        for value, minimum, maximum in ((self.max_response_age_seconds, 1, 120), (self.max_future_skew_seconds, 0, 60)):
            if type(value) is not int or not minimum <= value <= maximum:
                raise LicenChainConfigError("verification policy response age must be 1-120 seconds and skew 0-60 seconds (integers)")
        if any(type(value) is not bool for value in (self.require_validity_dates, self.strict_json, self.require_expected_identity_fields)):
            raise LicenChainConfigError("verification policy flags must be booleans")


DEFAULT_VERIFICATION_POLICY = VerificationPolicy()
STRICT_VERIFICATION_POLICY = VerificationPolicy(60, 0, True, True)


def effective_policy(base: VerificationPolicy, override: VerificationPolicy | None = None) -> VerificationPolicy:
    if not isinstance(base, VerificationPolicy) or (override is not None and not isinstance(override, VerificationPolicy)):
        raise LicenChainConfigError("policy must be a VerificationPolicy")
    if override is None:
        return base
    return VerificationPolicy(min(base.max_response_age_seconds, override.max_response_age_seconds),
                              min(base.max_future_skew_seconds, override.max_future_skew_seconds),
                              base.require_validity_dates or override.require_validity_dates,
                              base.strict_json or override.strict_json,
                              base.require_expected_identity_fields or override.require_expected_identity_fields)
