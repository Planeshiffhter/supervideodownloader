import pytest
from core.prod_batch2.f49_e2ee_stream import E2eeStreamingService
from core.prod_batch2.repositories import (
    Batch2SqliteDatabase,
    DomainValidationError,
)


@pytest.fixture
def fixture(tmp_path):
    db = Batch2SqliteDatabase(
        tmp_path / "f49.db", signing_secret="fixture", encryption_key="fixture"
    )
    try:
        yield db, E2eeStreamingService(db)
    finally:
        db.close()


def test_old_cipher_label_unavailable(fixture):
    _, svc = fixture
    with pytest.raises(DomainValidationError):
        svc.create_stream(
            "tenant",
            "owner",
            kms_key_id="fixture",
            cipher_suite="xchacha20_poly1305_envelope",
        )


def test_no_server_wrapped_keys_or_false_zero_knowledge(fixture):
    _, svc = fixture
    # Old default API must not silently create a server-decryptable stream.
    with pytest.raises(DomainValidationError):
        svc.create_stream("tenant", "owner", kms_key_id="fixture")


def test_no_mislabeled_aes_siv(fixture):
    _, svc = fixture
    with pytest.raises(DomainValidationError):
        svc.create_stream(
            "tenant",
            "owner",
            kms_key_id="fixture",
            cipher_suite="aes256_gcm_siv_envelope",
        )
