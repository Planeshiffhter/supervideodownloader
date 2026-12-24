"""Authenticated local defensive screening; no download or release."""

from contextlib import closing
from app.services.prod_auth_guard import (
    AuthGuardError,
    ProdAuthGuard,
    SqliteAuthRepository,
    load_validated_secrets,
    no_store_json,
)
from core.prod_batch3.f53_malware_gate import PreTransferMalwareGateService, MAX_FILE
from core.prod_batch3.repositories import (
    Batch3SqliteDatabase,
    DomainValidationError,
    ResourceNotFoundError,
    OptimisticLockError,
    RateLimitExceededError,
)

BASE = "/api/v2/supervideodownloader/pre-transfer-malware-gate/policies"


def configure_f53(app, database):
    secrets = load_validated_secrets()

    def principal(request):
        with closing(SqliteAuthRepository(database)) as auth:
            return ProdAuthGuard(auth, secrets).authenticate_request(
                request, required_role="admin"
            )

    async def handler(request):
        try:
            ident = principal(request)
            tenant, actor = ident.tenant_id, ident.actor_id
            pid = request.match_info.get("policy_id")
            action = request.match_info.get("action")
            payload = body = None
            if request.method == "POST":
                if ident.auth_method != "api_key":
                    return no_store_json({"error": "API key required."}, status=403)
                if action == "scan":
                    if request.content_type != "application/octet-stream":
                        return no_store_json(
                            {"error": "Expected raw bytes."}, status=415
                        )
                    data = bytearray()
                    async for chunk in request.content.iter_chunked(65536):
                        data.extend(chunk)
                        if len(data) > MAX_FILE:
                            return no_store_json(
                                {"error": "Fixture too large."}, status=413
                            )
                    payload = bytes(data)
                else:
                    if request.content_type != "application/json":
                        return no_store_json({"error": "Expected JSON."}, status=415)
                    body = await request.json()
                    if not isinstance(body, dict):
                        return no_store_json({"error": "Invalid fields."}, status=400)
                if principal(request) != ident:
                    return no_store_json({"error": "Credential changed."}, status=403)
            with closing(
                Batch3SqliteDatabase(
                    database,
                    signing_secret=secrets.signing_secret,
                    encryption_key=secrets.encryption_key,
                )
            ) as db:
                svc = PreTransferMalwareGateService(db)
                if request.method == "GET":
                    if pid is None:
                        return no_store_json(
                            {"policies": svc.list_policies(tenant, actor)}
                        )
                    current = svc.get_policy(tenant, pid, actor_id=actor)
                    if action == "verdicts":
                        return no_store_json(
                            {"verdicts": svc.list_verdicts(tenant, pid, actor_id=actor)}
                        )
                    return no_store_json(current)
                if pid is None:
                    allowed = {
                        "policy_name",
                        "allowed_containers",
                        "blocked_hashes",
                        "literal_markers",
                        "max_scan_budget_ms",
                    }
                    idem = request.headers.get("Idempotency-Key")
                    if (
                        not {"policy_name", "allowed_containers"}
                        <= set(body)
                        <= allowed
                        or not idem
                    ):
                        return no_store_json(
                            {"error": "Invalid policy fields/key."}, status=400
                        )
                    if "literal_markers" in body:
                        body["yara_patterns"] = body.pop("literal_markers")
                    status, result = svc.create_policy(
                        tenant, actor, **body, idempotency_key=idem
                    )
                    return no_store_json(result, status=status)
                if action == "scan":
                    idem = request.headers.get("Idempotency-Key")
                    if not idem:
                        return no_store_json({"error": "Missing scan key."}, status=400)
                    return no_store_json(
                        svc.scan_file_bytes(
                            tenant,
                            actor,
                            pid,
                            filename=request.headers.get("X-Filename"),
                            file_bytes=payload,
                            expected_version=int(
                                request.headers.get("X-Expected-Version", "0")
                            ),
                            idempotency_key=idem,
                        )
                    )
                if action == "held":
                    if set(body) != {"upload_id", "expected_version"}:
                        return no_store_json(
                            {"error": "Invalid source fields."}, status=400
                        )
                    return no_store_json(
                        svc.scan_held_upload(tenant, actor, pid, **body)
                    )
                if action == "retire":
                    if set(body) != {"expected_version"}:
                        return no_store_json({"error": "Invalid version."}, status=400)
                    return no_store_json(svc.delete_policy(tenant, actor, pid, **body))
                return no_store_json({"error": "Unknown operation."}, status=404)
        except AuthGuardError as error:
            return no_store_json({"error": error.code}, status=error.status)
        except ResourceNotFoundError:
            return no_store_json({"error": "NOT_FOUND"}, status=404)
        except OptimisticLockError as error:
            return no_store_json(
                {"error": error.code, "current_version": error.current_version},
                status=409,
            )
        except RateLimitExceededError as error:
            return no_store_json({"error": error.code}, status=429)
        except DomainValidationError as error:
            return no_store_json(
                {"error": error.code},
                status=409
                if error.code
                in {"SCAN_CONFLICT", "SOURCE_INTEGRITY", "IDEMPOTENCY_CONFLICT"}
                else 400,
            )
        except (ValueError, TypeError):
            return no_store_json({"error": "INVALID_REQUEST"}, status=400)

    app.router.add_get(BASE, handler)
    app.router.add_post(BASE, handler)
    app.router.add_get(BASE + "/{policy_id}", handler)
    app.router.add_get(BASE + "/{policy_id}/{action:verdicts}", handler)
    app.router.add_post(BASE + "/{policy_id}/{action:scan|held|retire}", handler)
