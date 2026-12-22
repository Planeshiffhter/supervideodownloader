"""The pinned BLAKE3 binding must support incremental known-vector hashing."""

from blake3 import blake3


def test_blake3_incremental_reference_vector():
    digest = blake3()
    digest.update(b"a")
    digest.update(b"bc")
    assert digest.hexdigest() == (
        "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
    )
