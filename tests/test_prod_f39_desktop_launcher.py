"""The optional desktop review must not create a missing database."""

from core.prod_platform.__main__ import main


def test_desktop_review_missing_database(tmp_path):
    missing = tmp_path / "missing.db"
    assert main(["desktop-review", "--database", str(missing)]) == 1
    assert not missing.exists()
