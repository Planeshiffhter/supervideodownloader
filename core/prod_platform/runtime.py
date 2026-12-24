"""Common HTTP application lifecycle for production transfer services."""

import asyncio
from pathlib import Path

from aiohttp import web

from core.prod_platform.migrations import apply_all_migrations


class FeatureUnavailableError(RuntimeError):
    """An explicitly requested feature is not present in this build."""


async def health(request: web.Request) -> web.Response:
    """Report readiness after the application has started."""
    return web.json_response({"status": "ok"}, headers={"Cache-Control": "no-store"})


def create_application(
    database: Path,
    *,
    f01_console: bool = False,
    f02_api: bool = False,
    f14_search: bool = False,
    f11_usage: bool = False,
    f20_billing: bool = False,
    f19_review: bool = False,
    f09_rebac: bool = False,
    f22_collab: bool = False,
    f05_rpc: bool = False,
    f23_analytics: bool = False,
    f24_pdf: bool = False,
    f25_flags: bool = False,
    f26_review: bool = False,
    f27_audit: bool = False,
    f28_context: bool = False,
    f29_preview: bool = False,
    f30_preview: bool = False,
    f31_integrity: bool = False,
    f32_preview: bool = False,
    f33_i18n: bool = False,
    f34_pwa: bool = False,
    f35_review: bool = False,
    f36_routing: bool = False,
    f37_review: bool = False,
    f38_workspace: bool = False,
    f40_review: bool = False,
    f42_review: bool = False,
    f44_review: bool = False,
    f45_review: bool = False,
    f46_review: bool = False,
    f47_review: bool = False,
    f48_review: bool = False,
    f49_review: bool = False,
    f50_review: bool = False,
    f51_review: bool = False,
    f52_review: bool = False,
    f53_review: bool = False,
    f54_review: bool = False,
) -> web.Application:
    """Build the app; failed migrations prevent the listener from starting."""
    app = web.Application()

    async def migrate(application: web.Application) -> None:
        await asyncio.to_thread(apply_all_migrations, database)

    app.on_startup.append(migrate)
    app.router.add_get("/healthz", health)
    if f01_console:
        try:
            from core.prod_batch9.f01_runtime import configure_f01
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch9.f01_runtime":
                raise
            raise FeatureUnavailableError(
                "The F01 console requires a build containing the F01 feature."
            ) from error

        from core.prod_batch9.ui_console import mount_batch9_console

        configure_f01(app, database)
        mount_batch9_console(app)
    if f02_api:
        try:
            from core.prod_batch9.f02_runtime import configure_f02
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch9.f02_runtime":
                raise
            raise FeatureUnavailableError(
                "The F02 API requires a build containing the F02 feature."
            ) from error
        configure_f02(app, database)
    if f14_search:
        try:
            from core.prod_batch11.f14_runtime import configure_f14
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch11.f14_runtime":
                raise
            raise FeatureUnavailableError(
                "The F14 search API requires a build containing the F14 feature."
            ) from error
        configure_f14(app, database)
    if f11_usage:
        try:
            from core.prod_batch11.f11_runtime import configure_f11
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch11.f11_runtime":
                raise
            raise FeatureUnavailableError(
                "The F11 usage API requires a build containing the F11 feature."
            ) from error
        configure_f11(app, database)
    if f20_billing:
        try:
            from core.prod_batch12.f20_runtime import configure_f20
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch12.f20_runtime":
                raise
            raise FeatureUnavailableError(
                "The F20 billing API requires a build containing the F20 feature."
            ) from error
        configure_f20(app, database)
    if f19_review:
        try:
            from core.prod_batch12.f19_runtime import configure_f19
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch12.f19_runtime":
                raise
            raise FeatureUnavailableError(
                "The F19 review API requires a build containing the F19 feature."
            ) from error
        configure_f19(app, database)
    if f09_rebac:
        try:
            from core.prod_batch10.f09_runtime import configure_f09
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch10.f09_runtime":
                raise
            raise FeatureUnavailableError(
                "The F09 relationship API requires a build containing the F09 feature."
            ) from error
        configure_f09(app, database)
    if f22_collab:
        try:
            from core.prod_batch13.f22_runtime import configure_f22
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch13.f22_runtime":
                raise
            raise FeatureUnavailableError(
                "The F22 collaboration API requires a build containing the F22 feature."
            ) from error
        configure_f22(app, database)
    if f05_rpc:
        try:
            from core.prod_batch9.f05_runtime import configure_f05
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch9.f05_runtime":
                raise
            raise FeatureUnavailableError(
                "The F05 RPC API requires a build containing the F05 feature."
            ) from error
        configure_f05(app, database)
    if f23_analytics:
        try:
            from core.prod_batch13.f23_runtime import configure_f23
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch13.f23_runtime":
                raise
            raise FeatureUnavailableError(
                "The F23 analytics API requires a build containing the F23 feature."
            ) from error
        configure_f23(app, database)
    if f24_pdf:
        try:
            from core.prod_batch13.f24_runtime import configure_f24
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch13.f24_runtime":
                raise
            raise FeatureUnavailableError(
                "The F24 PDF API requires a build containing the F24 feature."
            ) from error
        configure_f24(app, database)
    if f25_flags:
        try:
            from core.prod_batch13.f25_runtime import configure_f25
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch13.f25_runtime":
                raise
            raise FeatureUnavailableError(
                "The F25 rollout API requires a build containing the F25 feature."
            ) from error
        configure_f25(app, database)
    if f26_review:
        try:
            from core.prod_batch14.f26_runtime import configure_f26
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch14.f26_runtime":
                raise
            raise FeatureUnavailableError(
                "The F26 comms review API requires a build containing the F26 feature."
            ) from error
        configure_f26(app, database)
    if f27_audit:
        try:
            from core.prod_batch14.f27_runtime import configure_f27
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch14.f27_runtime":
                raise
            raise FeatureUnavailableError(
                "The F27 audit API requires a build containing the F27 feature."
            ) from error
        configure_f27(app, database)
    if f28_context:
        try:
            from core.prod_batch14.f28_runtime import configure_f28
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch14.f28_runtime":
                raise
            raise FeatureUnavailableError(
                "The F28 context API requires a build containing the F28 feature."
            ) from error
        configure_f28(app, database)
    if f29_preview:
        try:
            from core.prod_batch14.f29_runtime import configure_f29
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch14.f29_runtime":
                raise
            raise FeatureUnavailableError(
                "The F29 preview API requires a build containing the F29 feature."
            ) from error
        configure_f29(app, database)
    if f30_preview:
        try:
            from core.prod_batch14.f30_runtime import configure_f30
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch14.f30_runtime":
                raise
            raise FeatureUnavailableError(
                "The F30 preview API requires a build containing the F30 feature."
            ) from error
        configure_f30(app, database)
    if f31_integrity:
        try:
            from core.prod_batch15.f31_runtime import configure_f31
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch15.f31_runtime":
                raise
            raise FeatureUnavailableError(
                "The F31 integrity API requires a build containing the F31 feature."
            ) from error
        configure_f31(app, database)
    if f32_preview:
        try:
            from core.prod_batch15.f32_runtime import configure_f32
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch15.f32_runtime":
                raise
            raise FeatureUnavailableError(
                "The F32 preview API requires a build containing the F32 feature."
            ) from error
        configure_f32(app, database)
    if f33_i18n:
        try:
            from core.prod_batch15.f33_runtime import configure_f33
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch15.f33_runtime":
                raise
            raise FeatureUnavailableError(
                "The F33 locale API requires a build containing the F33 feature."
            ) from error
        configure_f33(app, database)
    if f34_pwa:
        try:
            from core.prod_batch15.f34_runtime import configure_f34
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch15.f34_runtime":
                raise
            raise FeatureUnavailableError(
                "The F34 PWA API requires a build containing the F34 feature."
            ) from error
        configure_f34(app, database)
    if f35_review:
        try:
            from core.prod_batch15.f35_runtime import configure_f35
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch15.f35_runtime":
                raise
            raise FeatureUnavailableError(
                "The F35 review API requires a build containing the F35 feature."
            ) from error
        configure_f35(app, database)
    if f36_routing:
        try:
            from core.prod_batch16.f36_runtime import configure_f36
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch16.f36_runtime":
                raise
            raise FeatureUnavailableError(
                "The F36 routing API requires a build containing the F36 feature."
            ) from error
        configure_f36(app, database)
    if f37_review:
        try:
            from core.prod_batch16.f37_runtime import configure_f37
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch16.f37_runtime":
                raise
            raise FeatureUnavailableError(
                "The F37 review API requires a build containing the F37 feature."
            ) from error
        configure_f37(app, database)
    if f38_workspace:
        try:
            from core.prod_batch16.f38_runtime import configure_f38
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch16.f38_runtime":
                raise
            raise FeatureUnavailableError(
                "The F38 workspace requires a build containing the F38 feature."
            ) from error
        configure_f38(app, database)
    if f40_review:
        try:
            from core.prod_batch16.f40_runtime import configure_f40
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch16.f40_runtime":
                raise
            raise FeatureUnavailableError(
                "The F40 review requires a build containing the F40 feature."
            ) from error
        configure_f40(app, database)
    if f42_review:
        try:
            from core.prod_batch1.f42_runtime import configure_f42
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch1.f42_runtime":
                raise
            raise FeatureUnavailableError(
                "The F42 review requires a build containing the F42 feature."
            ) from error
        configure_f42(app, database)
    if f44_review:
        try:
            from core.prod_batch1.f44_runtime import configure_f44
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch1.f44_runtime":
                raise
            raise FeatureUnavailableError(
                "The F44 review requires a build containing the F44 feature."
            ) from error
        configure_f44(app, database)
    if f45_review:
        try:
            from core.prod_batch1.f45_runtime import configure_f45
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch1.f45_runtime":
                raise
            raise FeatureUnavailableError(
                "The F45 review requires a build containing the F45 feature."
            ) from error
        configure_f45(app, database)
    if f46_review:
        try:
            from core.prod_batch2.f46_runtime import configure_f46
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch2.f46_runtime":
                raise
            raise FeatureUnavailableError(
                "The F46 review requires a build containing the F46 feature."
            ) from error
        configure_f46(app, database)
    if f47_review:
        try:
            from core.prod_batch2.f47_runtime import configure_f47
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch2.f47_runtime":
                raise
            raise FeatureUnavailableError(
                "The F47 review requires a build containing the F47 feature."
            ) from error
        configure_f47(app, database)
    if f48_review:
        try:
            from core.prod_batch2.f48_runtime import configure_f48
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch2.f48_runtime":
                raise
            raise FeatureUnavailableError(
                "The F48 review requires a build containing the F48 feature."
            ) from error
        configure_f48(app, database)
    if f49_review:
        try:
            from core.prod_batch2.f49_runtime import configure_f49
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch2.f49_runtime":
                raise
            raise FeatureUnavailableError(
                "The F49 review requires a build containing the F49 feature."
            ) from error
        configure_f49(app, database)
    if f50_review:
        try:
            from core.prod_batch2.f50_runtime import configure_f50
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch2.f50_runtime":
                raise
            raise FeatureUnavailableError(
                "The F50 review requires a build containing the F50 feature."
            ) from error
        configure_f50(app, database)
    if f51_review:
        try:
            from core.prod_batch3.f51_runtime import configure_f51
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch3.f51_runtime":
                raise
            raise FeatureUnavailableError(
                "The F51 review requires a build containing the F51 feature."
            ) from error
        configure_f51(app, database)
    if f52_review:
        try:
            from core.prod_batch3.f52_runtime import configure_f52
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch3.f52_runtime":
                raise
            raise FeatureUnavailableError(
                "The F52 review requires a build containing the F52 feature."
            ) from error
        configure_f52(app, database)
    if f53_review:
        try:
            from core.prod_batch3.f53_runtime import configure_f53
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch3.f53_runtime":
                raise
            raise FeatureUnavailableError(
                "The F53 review requires a build containing the F53 feature."
            ) from error
        configure_f53(app, database)
    if f54_review:
        try:
            from core.prod_batch3.f54_runtime import configure_f54
        except ModuleNotFoundError as error:
            if error.name != "core.prod_batch3.f54_runtime":
                raise
            raise FeatureUnavailableError(
                "The F54 review requires a build containing the F54 feature."
            ) from error
        configure_f54(app, database)
    return app
