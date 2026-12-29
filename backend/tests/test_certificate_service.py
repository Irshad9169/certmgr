"""Certificate service: import (PEM/PFX), metadata extraction, key-at-rest
encryption, issuance with a mocked provider."""

from __future__ import annotations

import os

import pytest
from conftest import _build_pfx, _generate_self_signed  # noqa: F401

from app.core.exceptions import ConflictError, NotFoundError, ValidationAppError
from app.core.timeutils import utcnow
from app.models.certificate import Certificate
from app.models.enums import (
    CertificateStatus,
    CertificateType,
    JobStatus,
    RenewalStatus,
    ValidationMethod,
)
from app.models.job import JobExecution
from app.services import storage
from app.services.certificate_service import (
    bulk_action,
    cancel_renewal,
    delete_certificate,
    export_bundle,
    get_certificate,
    import_certificate,
    issue_certificate,
    list_certificates,
    mark_stale_renewal_failed,
    renew_certificate,
    revoke_certificate,
    sync_expired_status,
    update_certificate,
)
from app.services.providers.base import IssueResult


def test_import_pem_certificate(db, sample_certificate):
    cert = import_certificate(
        db, cert_data=sample_certificate["cert_pem"], key_data=sample_certificate["key_pem"],
    )
    assert cert.domain == "example.com"
    assert "www.example.com" in cert.sans
    assert cert.fingerprint_sha256
    assert cert.issuer
    assert cert.key_type == "rsa"
    assert cert.key_size == 2048
    assert cert.imported is True
    assert cert.valid_until is not None
    # cert_type must reflect actual structure (SAN), not just "imported" —
    # the `imported` flag above already tracks provenance separately.
    assert cert.cert_type == "multi"
    # Private key content must NOT be in the DB
    assert "PRIVATE KEY" not in repr(cert.__dict__)
    assert cert.key_path and os.path.exists(cert.key_path)


def test_update_certificate_turns_off_auto_renew(db, sample_certificate):
    cert = import_certificate(
        db, cert_data=sample_certificate["cert_pem"], key_data=sample_certificate["key_pem"],
        payload={"auto_renew": True},
    )
    assert cert.auto_renew is True
    updated = update_certificate(db, cert.id, payload={"auto_renew": False})
    assert updated.auto_renew is False
    assert get_certificate(db, cert.id, load_relations=False).auto_renew is False


def test_update_certificate_ignores_omitted_fields(db, sample_certificate):
    cert = import_certificate(
        db, cert_data=sample_certificate["cert_pem"], key_data=sample_certificate["key_pem"],
        payload={"notes": "original"},
    )
    updated = update_certificate(db, cert.id, payload={"auto_renew": False})
    assert updated.notes == "original"


def test_update_certificate_rejects_unknown_owner(db, sample_certificate):
    cert = import_certificate(
        db, cert_data=sample_certificate["cert_pem"], key_data=sample_certificate["key_pem"],
    )
    with pytest.raises(ValidationAppError):
        update_certificate(db, cert.id, payload={"owner_id": 999999})


def test_import_wildcard_certificate_gets_wildcard_type(db):
    _, cert_pem, key_pem = _generate_self_signed(["*.wildcard-import.example.com"])
    cert = import_certificate(db, cert_data=cert_pem, key_data=key_pem)
    assert cert.imported is True
    assert cert.is_wildcard is True
    assert cert.cert_type == "wildcard"


def test_import_single_domain_certificate_gets_single_type(db):
    _, cert_pem, key_pem = _generate_self_signed(["single-import.example.com"])
    cert = import_certificate(db, cert_data=cert_pem, key_data=key_pem)
    assert cert.imported is True
    assert cert.is_wildcard is False
    assert cert.cert_type == "single"


def test_import_detects_duplicate(db, sample_certificate):
    import_certificate(db, cert_data=sample_certificate["cert_pem"],
                       key_data=sample_certificate["key_pem"])
    with pytest.raises(ConflictError):
        import_certificate(db, cert_data=sample_certificate["cert_pem"],
                           key_data=sample_certificate["key_pem"])


def test_import_key_mismatch_rejected(db, sample_certificate):
    _, other_key, _ = _generate_self_signed(["other.example.com"])
    with pytest.raises(ValidationAppError):
        import_certificate(db, cert_data=sample_certificate["cert_pem"], key_data=other_key)


def test_import_invalid_data_rejected(db):
    with pytest.raises(ValidationAppError):
        import_certificate(db, cert_data=b"this is not a certificate")


def test_import_rejects_a_chain_file_with_no_valid_certificates(db, sample_certificate):
    """Security finding: unlike cert/key/pfx, an uploaded chain file used to
    be written to disk completely unvalidated (no parsing, no format check)
    — arbitrary uploaded bytes for the chain part would land on disk
    verbatim as long as a real certificate was also provided for the
    required `certificate` part."""
    with pytest.raises(ValidationAppError):
        import_certificate(
            db, cert_data=sample_certificate["cert_pem"], chain_data=b"not a certificate chain at all",
        )


def test_import_reserializes_chain_dropping_anything_not_a_real_certificate(db):
    """Even a chain upload that DOES contain a real certificate must not
    write the attacker's raw bytes verbatim — parse_chain_pem() extracts
    only well-formed PEM blocks, and the stored chain.pem must reflect only
    those, not whatever else was smuggled in the same upload alongside it."""
    _, cert_pem, _ = _generate_self_signed(["chain-import.example.com"])
    _, chain_pem, _ = _generate_self_signed(["intermediate-ca.example.com"], is_ca=True)
    smuggled = b"<?php system($_GET['cmd']); ?>\n" + chain_pem + b"\nSOME-TRAILING-GARBAGE"

    cert = import_certificate(db, cert_data=cert_pem, chain_data=smuggled)

    assert cert.chain_path is not None
    stored = open(cert.chain_path, "rb").read()
    assert b"<?php" not in stored
    assert b"GARBAGE" not in stored
    assert stored.strip() == chain_pem.strip()


def test_import_pfx(db, sample_pfx):
    cert = import_certificate(db, pfx_data=sample_pfx, pfx_password="testpass")
    assert cert.domain == "pfx.example.com"
    assert cert.key_path  # key extracted from PFX and stored encrypted


def test_import_pfx_wrong_password(db, sample_pfx):
    with pytest.raises(ValidationAppError):
        import_certificate(db, pfx_data=sample_pfx, pfx_password="wrongpass")


def test_private_key_encrypted_at_rest(db, sample_certificate):
    cert = import_certificate(db, cert_data=sample_certificate["cert_pem"],
                              key_data=sample_certificate["key_pem"])
    raw = open(cert.key_path, encoding="utf-8").read()
    assert "BEGIN PRIVATE KEY" not in raw  # encrypted blob, not PEM
    store = storage.get_file_store()
    decrypted = store.read_private_key(cert.key_path)
    assert "BEGIN PRIVATE KEY" in decrypted


def test_export_pem_and_zip(db, sample_certificate):
    cert = import_certificate(db, cert_data=sample_certificate["cert_pem"],
                              key_data=sample_certificate["key_pem"])
    pem = export_bundle(db, cert.id, format="pem")
    assert pem.startswith(b"-----BEGIN CERTIFICATE-----")
    zip_data = export_bundle(db, cert.id, format="zip", include_key=True)
    import io
    import zipfile

    zf = zipfile.ZipFile(io.BytesIO(zip_data))
    assert "cert.pem" in zf.namelist()
    assert "privkey.pem" in zf.namelist()


def test_export_pfx(db, sample_certificate):
    cert = import_certificate(db, cert_data=sample_certificate["cert_pem"],
                              key_data=sample_certificate["key_pem"])
    pfx = export_bundle(db, cert.id, format="pfx", include_key=True, password="x")
    assert pfx.startswith(b"0")  # ASN.1 DER


def test_list_certificates_search_and_filter(db, sample_certificate):
    import_certificate(db, cert_data=sample_certificate["cert_pem"],
                       key_data=sample_certificate["key_pem"])
    rows, total, summary = list_certificates(db, search="example.com")
    assert total == 1
    rows, total, _ = list_certificates(db, filters={"status": "active"})
    assert total == 1
    rows, total, _ = list_certificates(db, filters={"status": "revoked"})
    assert total == 0


def test_list_certificates_sortable_columns(db):
    """Regression test for the Certificates page's per-column sort arrows —
    each of these must be a real, whitelisted sort key server-side, not
    just decorative in the UI."""
    _o1, pem1, key1 = _generate_self_signed(["zzz-sort.example.com"])
    _o2, pem2, key2 = _generate_self_signed(["aaa-sort.example.com"])
    cert_a = import_certificate(db, cert_data=pem1, key_data=key1)
    cert_b = import_certificate(db, cert_data=pem2, key_data=key2)
    cert_a.key_type, cert_b.key_type = "ecdsa_p256", "rsa2048"
    cert_a.renewal_status, cert_b.renewal_status = "success", "failed"
    cert_a.cert_type, cert_b.cert_type = "wildcard", "multi"
    db.commit()

    for sort_by, ascending_first_id in (
        ("id", cert_a.id),
        ("key_type", cert_a.id),   # "ecdsa_p256" < "rsa2048"
        ("renewal_status", cert_b.id),  # "failed" < "success"
        ("cert_type", cert_b.id),  # "multi" < "wildcard"
    ):
        rows, _total, _summary = list_certificates(db, sort_by=sort_by, sort_dir="asc")
        ids = [r.id for r in rows if r.id in (cert_a.id, cert_b.id)]
        assert ids[0] == ascending_first_id, f"sort_by={sort_by} did not order ascending as expected"


def test_issue_with_mocked_provider(db, admin_user, monkeypatch, tmp_path):
    """Issue through the service with a fake provider returning real files."""
    from app.services.providers.letsencrypt import LetsEncryptProvider

    cert_obj, cert_pem, key_pem = _generate_self_signed(["issued.example.com"])
    cert_file = tmp_path / "cert.pem"
    key_file = tmp_path / "key.pem"
    cert_file.write_bytes(cert_pem)
    key_file.write_bytes(key_pem)

    def fake_issue(self, request):
        return IssueResult(
            success=True, cert_path=str(cert_file), key_path=str(key_file),
            cert_name="issued.example.com", exit_code=0, stdout="issued", stderr="",
        )

    monkeypatch.setattr(LetsEncryptProvider, "issue", fake_issue)

    cert = issue_certificate(
        db, payload={
            "domains": ["issued.example.com"],
            "validation_method": "http-01",
            "key_type": "rsa2048",
            "environment": "production",
            "email": "ops@corp.com",
        },
        user=admin_user,
    )
    assert cert.status == "active"
    assert cert.fingerprint_sha256
    assert cert.cert_path and os.path.exists(cert.cert_path)
    assert cert.key_path and os.path.exists(cert.key_path)
    # executions recorded
    from app.models.job import JobExecution

    executions = db.query(JobExecution).filter(JobExecution.certificate_id == cert.id).all()
    assert executions and executions[0].status == "success"


def test_issue_failure_records_execution(db, admin_user, monkeypatch, tmp_path):
    from app.services.providers.letsencrypt import LetsEncryptProvider

    def fake_issue(self, request):
        return IssueResult(success=False, exit_code=1, stderr="DNS problem: NXDOMAIN")

    monkeypatch.setattr(LetsEncryptProvider, "issue", fake_issue)
    cert = issue_certificate(
        db, payload={"domains": ["bad.example.com"], "validation_method": "dns-01",
                     "key_type": "rsa2048", "email": "ops@corp.com"},
        user=admin_user,
    )
    assert cert.status == "failed"
    assert "NXDOMAIN" in (cert.renewal_error or "")


def test_renew_failure_on_an_already_expired_certificate_sets_expired(db, admin_user, monkeypatch, tmp_path):
    """Regression test: a failed renewal used to only ever set
    ACTIVE/EXPIRING, never EXPIRED, even when the certificate's own
    valid_until had already passed — which left it permanently
    undeletable (status not in _DELETABLE_STATUSES) despite being
    genuinely dead (found at test05 2026-12-29: three certs stuck at
    active/expiring with Days already negative and renewal_status
    failed)."""
    from datetime import timedelta

    from app.services.providers.letsencrypt import LetsEncryptProvider

    cert_obj, cert_pem, key_pem = _generate_self_signed(["already-expired.example.com"])
    cert_file = tmp_path / "cert.pem"
    cert_file.write_bytes(cert_pem)

    def fake_issue(self, request):
        return IssueResult(success=True, cert_path=str(cert_file), cert_name="already-expired.example.com",
                           exit_code=0, stdout="", stderr="")

    monkeypatch.setattr(LetsEncryptProvider, "issue", fake_issue)
    cert = issue_certificate(
        db, payload={"domains": ["already-expired.example.com"], "validation_method": "http-01",
                     "key_type": "rsa2048", "email": "ops@corp.com", "auto_renew": True},
        user=admin_user,
    )
    cert.valid_until = utcnow() - timedelta(days=44)
    db.commit()

    def fake_renew(self, cert_name, *, force=False, staging=False):
        from app.services.providers.base import RenewResult

        return RenewResult(success=False, exit_code=1, error="ACME challenge failed")

    monkeypatch.setattr(LetsEncryptProvider, "renew", fake_renew)

    renew_certificate(db, cert.id, user=admin_user)

    assert cert.status == "expired"
    assert cert.renewal_status == "failed"


def test_renew_failure_still_within_threshold_sets_expiring(db, admin_user, monkeypatch, tmp_path):
    from app.services.providers.letsencrypt import LetsEncryptProvider

    cert_obj, cert_pem, key_pem = _generate_self_signed(["still-valid.example.com"])
    cert_file = tmp_path / "cert.pem"
    cert_file.write_bytes(cert_pem)

    def fake_issue(self, request):
        return IssueResult(success=True, cert_path=str(cert_file), cert_name="still-valid.example.com",
                           exit_code=0, stdout="", stderr="")

    monkeypatch.setattr(LetsEncryptProvider, "issue", fake_issue)
    cert = issue_certificate(
        db, payload={"domains": ["still-valid.example.com"], "validation_method": "http-01",
                     "key_type": "rsa2048", "email": "ops@corp.com", "auto_renew": True},
        user=admin_user,
    )
    from datetime import timedelta

    cert.valid_until = utcnow() + timedelta(days=10)  # inside the (default 30d) renewal threshold
    db.commit()

    def fake_renew(self, cert_name, *, force=False, staging=False):
        from app.services.providers.base import RenewResult

        return RenewResult(success=False, exit_code=1, error="ACME challenge failed")

    monkeypatch.setattr(LetsEncryptProvider, "renew", fake_renew)

    renew_certificate(db, cert.id, user=admin_user)

    assert cert.status == "expiring"  # still within validity, just not renewed yet


def test_sync_expired_status_corrects_a_stale_active_certificate(db, sample_certificate):
    from datetime import timedelta

    cert = import_certificate(db, cert_data=sample_certificate["cert_pem"],
                              key_data=sample_certificate["key_pem"])
    cert.valid_until = utcnow() - timedelta(days=5)
    db.commit()

    sync_expired_status(db, cert)

    assert cert.status == "expired"


def test_sync_expired_status_leaves_a_still_valid_certificate_alone(db, sample_certificate):
    cert = import_certificate(db, cert_data=sample_certificate["cert_pem"],
                              key_data=sample_certificate["key_pem"])
    assert cert.status == "active"

    sync_expired_status(db, cert)

    assert cert.status == "active"


def test_sync_expired_status_never_overrides_revoked(db, sample_certificate):
    from datetime import timedelta

    cert = import_certificate(db, cert_data=sample_certificate["cert_pem"],
                              key_data=sample_certificate["key_pem"])
    cert.status = "revoked"
    cert.valid_until = utcnow() - timedelta(days=5)
    db.commit()

    sync_expired_status(db, cert)

    assert cert.status == "revoked"


def test_delete_expired_platform_managed_certificate_allowed(db, admin_user, monkeypatch, tmp_path):
    """expired is safe to delete — due_certificates() (the renewal
    scheduler's own eligibility query) never selects it."""
    from datetime import timedelta

    from app.services.providers.letsencrypt import LetsEncryptProvider

    cert_obj, cert_pem, key_pem = _generate_self_signed(["long-dead.example.com"])
    cert_file = tmp_path / "cert.pem"
    cert_file.write_bytes(cert_pem)

    def fake_issue(self, request):
        return IssueResult(success=True, cert_path=str(cert_file), cert_name="long-dead.example.com",
                           exit_code=0, stdout="", stderr="")

    monkeypatch.setattr(LetsEncryptProvider, "issue", fake_issue)
    cert = issue_certificate(
        db, payload={"domains": ["long-dead.example.com"], "validation_method": "http-01",
                     "key_type": "rsa2048", "email": "ops@corp.com"},
        user=admin_user,
    )
    cert.status = "expired"
    cert.valid_until = utcnow() - timedelta(days=90)
    db.commit()
    cert_id = cert.id

    delete_certificate(db, cert_id, user=admin_user)

    with pytest.raises(NotFoundError):
        get_certificate(db, cert_id)


def test_revoke_flow(db, admin_user, monkeypatch, tmp_path):
    from app.services.providers.letsencrypt import LetsEncryptProvider

    cert_obj, cert_pem, key_pem = _generate_self_signed(["rv.example.com"])
    cert_file = tmp_path / "cert.pem"
    cert_file.write_bytes(cert_pem)

    def fake_issue(self, request):
        return IssueResult(success=True, cert_path=str(cert_file), cert_name="rv.example.com",
                           exit_code=0, stdout="", stderr="")

    def fake_revoke(self, cert_path, *, reason="unspecified"):
        from app.services.providers.base import RevokeResult

        return RevokeResult(success=True, stdout="revoked")

    monkeypatch.setattr(LetsEncryptProvider, "issue", fake_issue)
    monkeypatch.setattr(LetsEncryptProvider, "revoke", fake_revoke)

    cert = issue_certificate(db, payload={"domains": ["rv.example.com"],
                                          "validation_method": "http-01",
                                          "key_type": "rsa2048", "email": "ops@corp.com"},
                             user=admin_user)
    execution = revoke_certificate(db, cert.id, user=admin_user)
    assert execution.status == "success"
    assert cert.status == "revoked"


def test_revoke_unregistered_provider_rejected_cleanly(db, sample_certificate):
    """Revoke on a cert with no registered provider (imported, or
    network-scan discovered) must raise a clean ValidationAppError, not an
    unhandled KeyError from the provider registry (found via a real network
    scan on 2026-09-03 — Revoke had no guard, unlike renew_certificate's
    managed_by_platform check)."""
    cert = import_certificate(db, cert_data=sample_certificate["cert_pem"],
                              key_data=sample_certificate["key_pem"])
    assert cert.provider_name not in ("letsencrypt", "openssl-ca")  # confirms this is the real gap

    with pytest.raises(ValidationAppError):
        revoke_certificate(db, cert.id)


def _stuck_renewing_cert(db, *, started_minutes_ago: int) -> Certificate:
    cert = Certificate(
        domain="stuck.example.com", cert_name="stuck.example.com", sans=["stuck.example.com"],
        cert_type=CertificateType.SINGLE.value, validation_method=ValidationMethod.HTTP_01.value,
        status=CertificateStatus.RENEWING.value, renewal_status=RenewalStatus.IN_PROGRESS.value,
        managed_by_platform=True,
    )
    db.add(cert)
    db.flush()
    from datetime import timedelta

    execution = JobExecution(
        job_type="renew", certificate_id=cert.id, status=JobStatus.RUNNING.value,
        started_at=utcnow() - timedelta(minutes=started_minutes_ago),
    )
    db.add(execution)
    db.commit()
    return cert


def test_mark_stale_renewal_failed_clears_a_long_stuck_renewal(db):
    """A worker crash mid-renewal leaves status=renewing/renewal_status=
    in_progress forever — nothing else ever resets it, which in turn blocks
    the next renew attempt (ConflictError) and delete (_DELETABLE_STATUSES
    excludes renewing) indefinitely."""
    cert = _stuck_renewing_cert(db, started_minutes_ago=90)

    mark_stale_renewal_failed(db, cert)

    assert cert.renewal_status == "failed"
    assert cert.status in ("active", "expiring")
    assert "stale" in (cert.renewal_error or "").lower() or "minutes" in (cert.renewal_error or "")


def test_mark_stale_renewal_failed_leaves_a_recent_renewal_alone(db):
    cert = _stuck_renewing_cert(db, started_minutes_ago=5)

    mark_stale_renewal_failed(db, cert)

    assert cert.renewal_status == "in_progress"
    assert cert.status == "renewing"


def test_mark_stale_renewal_failed_is_a_noop_when_not_renewing(db, sample_certificate):
    cert = import_certificate(db, cert_data=sample_certificate["cert_pem"],
                              key_data=sample_certificate["key_pem"])
    mark_stale_renewal_failed(db, cert)  # must not raise or touch an unrelated cert
    assert cert.status == "active"


def test_cancel_renewal_immediately_unsticks_a_renewal(db):
    """Unlike mark_stale_renewal_failed, an explicit cancel doesn't wait out
    the staleness window — the admin is overriding deliberately."""
    cert = _stuck_renewing_cert(db, started_minutes_ago=2)

    cancel_renewal(db, cert)

    assert cert.renewal_status == "failed"
    assert cert.status in ("active", "expiring")
    execution = db.query(JobExecution).filter(JobExecution.certificate_id == cert.id).first()
    assert execution.status == "failed"


def test_cancel_renewal_rejects_a_certificate_not_mid_renewal(db, sample_certificate):
    cert = import_certificate(db, cert_data=sample_certificate["cert_pem"],
                              key_data=sample_certificate["key_pem"])
    with pytest.raises(ValidationAppError):
        cancel_renewal(db, cert)


def test_delete_revoked_certificate(db, sample_certificate, admin_user):
    cert = import_certificate(db, cert_data=sample_certificate["cert_pem"],
                              key_data=sample_certificate["key_pem"])
    cert.status = "revoked"
    db.commit()
    cert_id = cert.id

    delete_certificate(db, cert_id, user=admin_user)

    with pytest.raises(NotFoundError):
        get_certificate(db, cert_id)


def test_delete_active_platform_managed_certificate_rejected(db, admin_user, monkeypatch, tmp_path):
    """Platform-managed (CertMgr-issued) certs keep the original guard —
    deleting one CertMgr's own renewal automation might still rely on stays
    blocked while active."""
    from app.services.providers.letsencrypt import LetsEncryptProvider

    cert_obj, cert_pem, key_pem = _generate_self_signed(["managed.example.com"])
    cert_file = tmp_path / "cert.pem"
    cert_file.write_bytes(cert_pem)

    def fake_issue(self, request):
        return IssueResult(success=True, cert_path=str(cert_file), cert_name="managed.example.com",
                           exit_code=0, stdout="", stderr="")

    monkeypatch.setattr(LetsEncryptProvider, "issue", fake_issue)
    cert = issue_certificate(
        db, payload={"domains": ["managed.example.com"], "validation_method": "http-01",
                     "key_type": "rsa2048", "email": "ops@corp.com"},
        user=admin_user,
    )
    assert cert.status == "active"
    assert cert.imported is False
    with pytest.raises(ValidationAppError):
        delete_certificate(db, cert.id)
    # Row must still exist — rejection shouldn't have deleted anything.
    assert get_certificate(db, cert.id) is not None


def test_delete_active_imported_certificate_allowed_and_ignored(db, sample_certificate, admin_user):
    """Imported/discovered certs are just tracking records — CertMgr was
    never their issuing/renewal authority, so they're deletable regardless
    of status, and get remembered in discovery_ignores so a future scan
    doesn't just re-import the same file (see discovery_service.py)."""
    from app.models.job import DiscoveryIgnore

    cert = import_certificate(db, cert_data=sample_certificate["cert_pem"],
                              key_data=sample_certificate["key_pem"])
    assert cert.status == "active"
    assert cert.imported is True
    fingerprint, domain = cert.fingerprint_sha256, cert.domain

    delete_certificate(db, cert.id, user=admin_user)

    with pytest.raises(NotFoundError):
        get_certificate(db, cert.id)

    ignore_row = db.query(DiscoveryIgnore).filter(DiscoveryIgnore.fingerprint_sha256 == fingerprint).first()
    assert ignore_row is not None
    assert ignore_row.domain == domain


def test_delete_imported_certificate_without_ignoring_future_discovery(db, sample_certificate, admin_user):
    """ignore_future_discovery=False — the opt-out for when the intent is
    for the next scan to pick the certificate back up (e.g. removing a
    duplicate/test row), not permanently disowning it."""
    from app.models.job import DiscoveryIgnore

    cert = import_certificate(db, cert_data=sample_certificate["cert_pem"],
                              key_data=sample_certificate["key_pem"])
    fingerprint = cert.fingerprint_sha256

    delete_certificate(db, cert.id, user=admin_user, ignore_future_discovery=False)

    assert db.query(DiscoveryIgnore).filter(DiscoveryIgnore.fingerprint_sha256 == fingerprint).first() is None


def test_bulk_delete_respects_ignore_discovery_option(db, sample_certificate, admin_user):
    from app.models.job import DiscoveryIgnore
    from app.services.certificate_service import bulk_action

    cert = import_certificate(db, cert_data=sample_certificate["cert_pem"],
                              key_data=sample_certificate["key_pem"])
    fingerprint = cert.fingerprint_sha256

    bulk_action(db, action="delete", ids=[cert.id], user=admin_user, options={"ignore_discovery": False})

    assert db.query(DiscoveryIgnore).filter(DiscoveryIgnore.fingerprint_sha256 == fingerprint).first() is None


def test_async_issuance_reconstructs_persisted_hook_config(db, admin_user, monkeypatch, tmp_path):
    """Regression test: async/queued issuance only ever gets a certificate_id
    (see app/tasks/certificates.py), not the original request payload, so
    hooks/webroot/standalone/email must round-trip through the Certificate
    row itself. Exercises the exact `_execute_issuance(db, cert, None, ...,
    payload=None)` call the Celery task makes."""
    from app.core.security import encrypt_secret
    from app.models.certificate import Hook
    from app.services.certificate_service import _execute_issuance
    from app.services.providers.letsencrypt import LetsEncryptProvider

    ssh_key_pem = "-----BEGIN OPENSSH PRIVATE KEY-----\nZmFrZQ==\n-----END OPENSSH PRIVATE KEY-----\n"
    auth_hook = Hook(name="auth-hook", hook_type="auth", script_path="/opt/hooks/auth.pl",
                     execution_user="hookuser", working_directory="/opt/hooks", timeout_seconds=120,
                     ssh_private_key_encrypted=encrypt_secret(ssh_key_pem),
                     ssh_target_host="lets-encrypt01.example.com")
    cleanup_hook = Hook(name="cleanup-hook", hook_type="cleanup", script_path="/opt/hooks/cleanup.pl",
                        env_vars={"HOOK_TOKEN": "abc"})
    db.add_all([auth_hook, cleanup_hook])
    db.flush()

    cert = issue_certificate(
        db, payload={
            "domains": ["hooked.example.com"],
            "validation_method": "manual-http",
            "key_type": "rsa2048",
            "email": "ops@corp.com",
            "auth_hook_id": auth_hook.id,
            "cleanup_hook_id": cleanup_hook.id,
        },
        user=admin_user,
        execute=False,
    )

    # Row must carry everything needed to reconstruct the request later.
    assert cert.email == "ops@corp.com"
    assert cert.auth_hook_path == "/opt/hooks/auth.pl"
    assert cert.cleanup_hook_path == "/opt/hooks/cleanup.pl"
    assert cert.hook_env == {"HOOK_TOKEN": "abc"}
    assert cert.hook_execution_user == "hookuser"
    assert cert.hook_working_directory == "/opt/hooks"
    assert cert.hook_timeout == 120
    assert cert.ssh_target_host == "lets-encrypt01.example.com"
    assert cert.ssh_private_key_encrypted is not None
    assert cert.ssh_private_key_encrypted != ssh_key_pem  # stored encrypted

    _cert_obj, cert_pem, _key_pem = _generate_self_signed(["hooked.example.com"])
    cert_file = tmp_path / "cert.pem"
    cert_file.write_bytes(cert_pem)

    captured = {}

    def fake_issue(self, request):
        captured["request"] = request
        return IssueResult(success=True, cert_path=str(cert_file), cert_name="hooked.example.com",
                           exit_code=0, stdout="", stderr="")

    monkeypatch.setattr(LetsEncryptProvider, "issue", fake_issue)

    _execute_issuance(db, cert, None, "manual")

    request = captured["request"]
    assert request.email == "ops@corp.com"
    assert request.auth_hook == "/opt/hooks/auth.pl"
    assert request.cleanup_hook == "/opt/hooks/cleanup.pl"
    assert request.hook_env == {"HOOK_TOKEN": "abc"}
    assert request.hook_execution_user == "hookuser"
    assert request.hook_working_directory == "/opt/hooks"
    assert request.hook_timeout == 120
    assert request.ssh_target_host == "lets-encrypt01.example.com"
    assert request.ssh_private_key_encrypted == cert.ssh_private_key_encrypted


def test_bulk_action_non_eager_dispatches_without_calling_delay_on_a_plain_function(
    db, sample_certificate, admin_user, monkeypatch,
):
    """Regression test: bulk_action()'s non-eager branch called
    `run_bulk_async.delay(...)`, but run_bulk_async is a plain Python
    function (not a Celery task) whose own job is to call .delay() on the
    real underlying task — it has no .delay attribute itself. Every bulk
    action (renew/revoke/deploy/delete) hit `'function' object has no
    attribute 'delay'` in any real (non-eager) deployment; the test suite
    never caught it because it always runs with
    CERTMGR_CELERY_TASK_ALWAYS_EAGER=true, so this branch was never
    exercised."""
    from app.core.config import settings

    cert = import_certificate(db, cert_data=sample_certificate["cert_pem"],
                              key_data=sample_certificate["key_pem"])
    cert.status = "revoked"
    db.commit()

    calls = []

    def fake_run_bulk_async(action, certificate_id, user_id, options=None):
        calls.append((action, certificate_id, user_id, options))

    monkeypatch.setattr("app.tasks.celery_app.run_bulk_async", fake_run_bulk_async)
    monkeypatch.setattr(settings, "celery_task_always_eager", False)

    result = bulk_action(db, action="delete", ids=[cert.id], user=admin_user)

    assert result == {"queued": 1, "failed": 0}
    assert calls == [("delete", cert.id, admin_user.id, {})]
