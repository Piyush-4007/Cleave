"""Lambda collector — functions, execution roles, function URLs, env vars. Regional."""
from __future__ import annotations
from ._util import as_doc
from .base import collector, paginate
from ..credscan import env_fields, redact_env, scan_fields


@collector("lambda")
def collect(ctx) -> list[dict]:
    def in_region(region: str) -> list[dict]:
        out: list[dict] = []
        try:
            lam = ctx.client("lambda", region)
            for fn in paginate(lam, "list_functions", "Functions"):
                name = fn["FunctionName"]
                env = (fn.get("Environment") or {}).get("Variables")
                url_auth, url_created = None, None
                try:
                    url = lam.get_function_url_config(FunctionName=name)
                    url_auth, url_created = url.get("AuthType"), url.get("CreationTime")
                except Exception:  # noqa: BLE001 - no URL configured
                    pass
                # who may invoke it: {} = no policy at all, None = could not be read
                policy = None
                try:
                    policy = as_doc(lam.get_policy(FunctionName=name)["Policy"])
                except Exception as e:  # noqa: BLE001
                    if "ResourceNotFound" in type(e).__name__:
                        policy = {}
                out.append({
                    "ResourcePolicy": policy,
                    "_type": "LambdaFunction", "_id": fn["FunctionArn"], "Region": region,
                    "FunctionName": name, "Arn": fn["FunctionArn"],
                    "Role": fn.get("Role"), "Runtime": fn.get("Runtime"),
                    "FunctionUrlAuthType": url_auth, "FunctionUrlCreated": url_created,
                    "EnvVars": redact_env(env), "CredentialHits": scan_fields(env_fields(env)),
                })
        except Exception:  # noqa: BLE001
            pass  # keep what this region yielded before the failure
        return out

    return ctx.per_region(in_region)
