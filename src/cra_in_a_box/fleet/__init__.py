"""Product and device inventory, with the Article 13(8) support period."""

from .inventory import (
    CONFORMITY_ROUTE,
    CRA_CLASSES,
    MINIMUM_SUPPORT_YEARS,
    TECHDOC_RETENTION_YEARS,
    Device,
    Fleet,
    Product,
)

__all__ = [
    "CRA_CLASSES", "CONFORMITY_ROUTE", "MINIMUM_SUPPORT_YEARS",
    "TECHDOC_RETENTION_YEARS", "Device", "Fleet", "Product",
]
