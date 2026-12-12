import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))

from sd_builder import ALICE, BASE_ACES, ad_blob, registry_blob  # noqa: E402


@pytest.fixture
def base_aces():
    return list(BASE_ACES)


@pytest.fixture
def registry_with_alice():
    return registry_blob(extra=True)


@pytest.fixture
def ad_with_alice():
    return ad_blob(extra=True)


@pytest.fixture
def registry_clean():
    return registry_blob(extra=False)


@pytest.fixture
def ad_clean():
    return ad_blob(extra=False)


@pytest.fixture
def alice_sid():
    return ALICE
