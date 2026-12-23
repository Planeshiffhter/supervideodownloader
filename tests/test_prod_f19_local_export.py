"""Offline import format parsing with bounded, credential-free input."""

import pytest

from core.prod_batch12.f19_local_import import parse_export
from core.prod_batch12.repositories import DomainValidationError


@pytest.mark.parametrize(
    ("kind", "data"),
    [
        ("idm_csv", b"URL,Title\nhttps://example.com/a,A\n"),
        ("aria2_txt", b"https://example.com/a\n"),
        (
            "ytdlp_json",
            b'{"entries":[{"webpage_url":"https://example.com/a","title":"A","headers":{"Cookie":"discard"}}]}',
        ),
        ("browser_bookmarks", b'<DL><DT><A HREF="https://example.com/a">A</A></DL>'),
    ],
)
def test_offline_formats(kind, data):
    result = parse_export(data, kind)
    assert len(result) == 1 and result[0]["url"] == "https://example.com/a"
    assert set(result[0]) <= {"url", "title"}


@pytest.mark.parametrize(
    ("kind", "data"),
    [
        ("aria2_txt", b"https://example.com/a\n  header=Cookie:unsafe\n"),
        ("aria2_txt", b"https://example.com/a?token=fixture\n"),
        ("aria2_txt", b"https://user:pass@example.com/a\n"),
        ("aria2_txt", b"https://127.0.0.1/a\n"),
        ("idm_csv", b"URL,Auth\nhttps://example.com/a,fixture\n"),
        ("browser_bookmarks", b'<a href="file:///etc/hosts">fixture</a>'),
        ("ytdlp_json", b'{"entries":[]}'),
    ],
)
def test_invalid_import_is_rejected(kind, data):
    with pytest.raises(DomainValidationError):
        parse_export(data, kind)
