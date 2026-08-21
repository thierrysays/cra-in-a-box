"""Products, devices, and the support period.

Article 13(8) requires a support period during which vulnerabilities are handled
— **at least five years**, unless the product's expected lifetime is shorter, in
which case the shorter period must be justified. Most organisations discover
this obligation as an accounting problem: a product sold in year one carries a
maintenance liability into year six, and nobody costed it.

The inventory here is deliberately two-level. A **product** is what is placed on
the market and what carries CRA obligations. A **device** is one deployed
instance running one firmware version. Conflating them is the most common
modelling error in this domain, and it is what makes the question "which of our
customers is exposed?" unanswerable.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Iterable

from ..clock import add_years, iso, parse_iso
from ..errors import ConfigurationError, SupportPeriodError

#: Product categories under Annex III / Annex IV. The conformity route hardens
#: as the category rises; a manufacturer who guesses low here has chosen the
#: wrong assessment procedure, which is a market-surveillance finding rather
#: than a technical defect.
CRA_CLASSES = ("default", "important-class-i", "important-class-ii", "critical")

CONFORMITY_ROUTE = {
    "default": "internal control (Module A) — self-assessment",
    "important-class-i": (
        "full application of harmonised standards, common specifications or "
        "European cybersecurity certification scheme; otherwise third-party "
        "assessment (Module B+C or H)"
    ),
    "important-class-ii": "third-party assessment (Module B+C or Module H)",
    "critical": (
        "European cybersecurity certification scheme at assurance level "
        "'substantial' where required by delegated act"
    ),
}

#: Article 13(8).
MINIMUM_SUPPORT_YEARS = 5

#: Annex VII / Article 31: technical documentation kept for ten years after the
#: product is placed on the market, or the support period, whichever is longer.
TECHDOC_RETENTION_YEARS = 10


@dataclass(frozen=True)
class Product:
    product_id: str
    name: str
    manufacturer: str
    cra_class: str
    placed_on_market: str
    support_period_end: str
    intended_purpose: str
    #: Set only when the support period is deliberately shorter than five years.
    shorter_support_justification: str | None = None

    def __post_init__(self) -> None:
        if self.cra_class not in CRA_CLASSES:
            raise ConfigurationError(
                f"{self.product_id}: cra_class must be one of {CRA_CLASSES}"
            )
        if len(self.intended_purpose.strip()) < 16:
            raise ConfigurationError(
                f"{self.product_id}: intended_purpose must be substantive — it is "
                "the basis of the risk assessment under Annex I"
            )
        start = parse_iso(self.placed_on_market)
        end = parse_iso(self.support_period_end)
        if end <= start:
            raise SupportPeriodError(
                f"{self.product_id}: support period ends before the product was "
                "placed on the market"
            )
        # Calendar years, not 365-day years: a five-year obligation that expires
        # a day early because of leap years is a breach nobody would notice.
        minimum_end = add_years(start, MINIMUM_SUPPORT_YEARS)
        if end < minimum_end and not self.shorter_support_justification:
            raise SupportPeriodError(
                f"{self.product_id}: Article 13(8) requires at least "
                f"{MINIMUM_SUPPORT_YEARS} years of support (until "
                f"{iso(minimum_end)}); a shorter period requires a documented "
                "justification based on the expected product lifetime"
            )

    @property
    def conformity_route(self) -> str:
        return CONFORMITY_ROUTE[self.cra_class]

    @property
    def techdoc_retention_until(self) -> str:
        placed = parse_iso(self.placed_on_market)
        end = parse_iso(self.support_period_end)
        ten_years = add_years(placed, TECHDOC_RETENTION_YEARS)
        return iso(max(ten_years, end))

    def support_days_remaining(self, now: datetime) -> int:
        return (parse_iso(self.support_period_end) - now).days

    def in_support(self, now: datetime) -> bool:
        return now <= parse_iso(self.support_period_end)

    def to_dict(self) -> dict[str, Any]:
        return {
            "product_id": self.product_id,
            "name": self.name,
            "manufacturer": self.manufacturer,
            "cra_class": self.cra_class,
            "conformity_route": self.conformity_route,
            "placed_on_market": self.placed_on_market,
            "support_period_end": self.support_period_end,
            "intended_purpose": self.intended_purpose,
            "shorter_support_justification": self.shorter_support_justification,
            "techdoc_retention_until": self.techdoc_retention_until,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Product":
        missing = [
            f for f in ("product_id", "name", "manufacturer", "cra_class",
                        "placed_on_market", "support_period_end", "intended_purpose")
            if f not in raw
        ]
        if missing:
            raise ConfigurationError(f"product missing fields: {missing}")
        return cls(
            product_id=raw["product_id"],
            name=raw["name"],
            manufacturer=raw["manufacturer"],
            cra_class=raw["cra_class"],
            placed_on_market=raw["placed_on_market"],
            support_period_end=raw["support_period_end"],
            intended_purpose=raw["intended_purpose"],
            shorter_support_justification=raw.get("shorter_support_justification"),
        )


@dataclass(frozen=True)
class Device:
    """One deployed instance running one firmware version."""

    device_id: str
    product_id: str
    firmware_version: str
    security_version: int
    deployed_at: str
    site: str = "unspecified"

    def __post_init__(self) -> None:
        if self.security_version < 0:
            raise ConfigurationError(
                f"{self.device_id}: security_version must not be negative"
            )

    def to_dict(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "product_id": self.product_id,
            "firmware_version": self.firmware_version,
            "security_version": self.security_version,
            "deployed_at": self.deployed_at,
            "site": self.site,
        }

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Device":
        missing = [
            f for f in ("device_id", "product_id", "firmware_version",
                        "security_version", "deployed_at")
            if f not in raw
        ]
        if missing:
            raise ConfigurationError(f"device missing fields: {missing}")
        return cls(
            device_id=raw["device_id"],
            product_id=raw["product_id"],
            firmware_version=raw["firmware_version"],
            security_version=int(raw["security_version"]),
            deployed_at=raw["deployed_at"],
            site=raw.get("site", "unspecified"),
        )


class Fleet:
    """The inventory. Refuses to hold a device whose product it does not know."""

    SCHEMA = "cra-in-a-box/fleet/v1"

    def __init__(self, products: Iterable[Product], devices: Iterable[Device]) -> None:
        self.products: dict[str, Product] = {p.product_id: p for p in products}
        self.devices: dict[str, Device] = {}
        for device in devices:
            if device.product_id not in self.products:
                raise ConfigurationError(
                    f"device {device.device_id!r} references unknown product "
                    f"{device.product_id!r}: an unattributable device cannot be "
                    "reported on under Article 14"
                )
            if device.device_id in self.devices:
                raise ConfigurationError(f"duplicate device id {device.device_id!r}")
            self.devices[device.device_id] = device

    # ------------------------------------------------------------------ queries
    def devices_of(self, product_id: str) -> list[Device]:
        return [d for d in self.devices.values() if d.product_id == product_id]

    def firmware_versions(self, product_id: str) -> set[str]:
        return {d.firmware_version for d in self.devices_of(product_id)}

    def support_report(self, now: datetime, horizon_days: int = 365) -> dict[str, Any]:
        """Which products fall out of support, and how many devices go with them.

        The number that changes a conversation is not the date but the device
        count behind it: 'support ends in eleven months' is a diary entry,
        'support ends in eleven months for 4 200 installed units' is a decision.
        """
        expiring, expired, supported = [], [], []
        for product in self.products.values():
            days_remaining = product.support_days_remaining(now)
            row: dict[str, Any] = {
                "product_id": product.product_id,
                "name": product.name,
                "support_period_end": product.support_period_end,
                "days_remaining": days_remaining,
                "devices": len(self.devices_of(product.product_id)),
                "techdoc_retention_until": product.techdoc_retention_until,
            }
            if not product.in_support(now):
                expired.append(row)
            elif days_remaining <= horizon_days:
                expiring.append(row)
            else:
                supported.append(row)
        return {
            "as_of": iso(now),
            "horizon_days": horizon_days,
            "expired": sorted(expired, key=lambda r: r["support_period_end"]),
            "expiring": sorted(expiring, key=lambda r: r["days_remaining"]),
            "supported": sorted(supported, key=lambda r: r["days_remaining"]),
            "devices_out_of_support": sum(r["devices"] for r in expired),
            "devices_expiring": sum(r["devices"] for r in expiring),
        }

    # --------------------------------------------------------------- (de)serialise
    def to_document(self) -> dict[str, Any]:
        return {
            "schema": self.SCHEMA,
            "products": [p.to_dict() for p in self.products.values()],
            "devices": [d.to_dict() for d in self.devices.values()],
        }

    @classmethod
    def from_document(cls, document: Any) -> "Fleet":
        if not isinstance(document, dict) or document.get("schema") != cls.SCHEMA:
            raise ConfigurationError(f"fleet document must use schema {cls.SCHEMA!r}")
        return cls(
            products=[Product.from_dict(p) for p in document.get("products", [])],
            devices=[Device.from_dict(d) for d in document.get("devices", [])],
        )
