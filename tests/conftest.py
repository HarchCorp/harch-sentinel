"""Shared test helpers — import adapters with fixture data injected."""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "pipeline"))

from sentinel.records import IntelRecord, Provenance  # noqa: E402

FIX = os.path.join(HERE, "fixtures")
DATA = os.path.join(REPO, "data")


@pytest.fixture
def kev_fixture():
    with open(os.path.join(FIX, "kev.json"), encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture
def nvd_fixture():
    with open(os.path.join(FIX, "nvd.json"), encoding="utf-8") as f:
        return json.load(f)


@pytest.fixture
def certfr_text():
    with open(os.path.join(FIX, "certfr.xml"), encoding="utf-8") as f:
        return f.read()


@pytest.fixture
def talos_text():
    with open(os.path.join(FIX, "talos.xml"), encoding="utf-8") as f:
        return f.read()


@pytest.fixture
def dgssi_text():
    with open(os.path.join(FIX, "dgssi.html"), encoding="utf-8") as f:
        return f.read()


def make_record(**kw):
    """A valid baseline record for validation tests."""
    base = dict(
        rec_id="TEST-0001",
        rtype="advisory",
        title="Test record",
        summary="A test record with full provenance.",
        provenance=Provenance(
            name="cert-fr",
            url="https://www.cert.cyber.gouv.fr/avis/CERTFR-2026-AVI-1000/",
            published="2026-12-01",
            retrieved_at="2026-12-04T10:00:00Z",
            license_id="etalab-2.0",
        ),
    )
    base.update(kw)
    return IntelRecord(**base)
