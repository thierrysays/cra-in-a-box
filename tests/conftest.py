from __future__ import annotations

from datetime import datetime, timezone

import pytest

from cra_in_a_box.canonical import SigningKey
from cra_in_a_box.clock import FrozenClock
from cra_in_a_box.demo import demo_components, demo_feed, demo_fleet, demo_vex
from cra_in_a_box.sbom import build_sbom

NOW = datetime(2026, 9, 15, 8, 40, 0, tzinfo=timezone.utc)


@pytest.fixture
def clock() -> FrozenClock:
    return FrozenClock(NOW)


@pytest.fixture
def now() -> datetime:
    return NOW


@pytest.fixture
def key() -> SigningKey:
    return SigningKey.generate("release-signing-2026")


@pytest.fixture
def public_keys(key) -> dict[str, str]:
    return {key.key_id: key.public_key_b64}


@pytest.fixture
def fleet():
    return demo_fleet()


@pytest.fixture
def feed():
    return demo_feed()


@pytest.fixture
def vex(now):
    return demo_vex(now)


@pytest.fixture
def sbom(now):
    return build_sbom(
        product_id="GEA-100",
        product_name="GEA-100 inspection controller",
        manufacturer="Glossolalie Advisory (showcase)",
        firmware_version="2.3.0",
        components=demo_components(),
        generated_at=now,
    )


@pytest.fixture
def patched_sbom(now):
    return build_sbom(
        product_id="GEA-100",
        product_name="GEA-100 inspection controller",
        manufacturer="Glossolalie Advisory (showcase)",
        firmware_version="2.3.1",
        components=demo_components(patched=True),
        generated_at=now,
    )


@pytest.fixture
def artifact(tmp_path):
    path = tmp_path / "firmware.bin"
    path.write_bytes(b"firmware image for tests")
    return str(path)
