import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from oidlink.analyze import analyze

FIXTURES = os.path.join(os.path.dirname(__file__), "fixtures")


def _load(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as handle:
        return json.load(handle)


@pytest.fixture(scope="session")
def vulnerable_document():
    return _load("vulnerable.json")


@pytest.fixture(scope="session")
def clean_document():
    return _load("clean.json")


@pytest.fixture(scope="session")
def vulnerable_report(vulnerable_document):
    return analyze(vulnerable_document)


@pytest.fixture(scope="session")
def clean_report(clean_document):
    return analyze(clean_document)
