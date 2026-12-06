from src.textkit import squash, token_count
from tests.context import collect


def test_squash():
    assert squash(" a  b\tc ") == "a b c"


def test_token_count():
    assert token_count("x  y z") == 3
