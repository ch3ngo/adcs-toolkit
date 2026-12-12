import os

import pytest

from escaudit.analyze import analyze
from escaudit.model import Document

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


@pytest.fixture(scope="session")
def clean_document():
    return Document.load(os.path.join(FIXTURES, "clean_ca.json"))


@pytest.fixture(scope="session")
def dirty_document():
    return Document.load(os.path.join(FIXTURES, "dirty_ca.json"))


@pytest.fixture(scope="session")
def clean_report(clean_document):
    return analyze(clean_document, source="clean_ca.json")


@pytest.fixture(scope="session")
def dirty_report(dirty_document):
    return analyze(dirty_document, source="dirty_ca.json")
