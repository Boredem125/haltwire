"""No test may write the real key home. A fixture for a whole module starts before the ones for
each test: test_quiet.py left a project in the user's own list with every run."""
import os

import pytest

from sandbox.connector import keyhome


@pytest.fixture(scope="module")
def early():
    return os.environ.get("SANDBOX_KEY_HOME"), keyhome.key_home_root()


def test_a_module_fixture_has_a_key_home_of_its_own(early, tmp_path_factory):
    setting, home = early
    assert setting, "it would use the real one"
    assert home.resolve().is_relative_to(tmp_path_factory.getbasetemp().resolve())
