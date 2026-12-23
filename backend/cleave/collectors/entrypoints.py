"""Collectors for the ways in from the internet that belong to no other collector: load
balancers, Cognito identity pools, and publicly shared snapshots and images. Regional.
Reads and normalises only; what is dangerous is decided in reachability/entry.py."""
from __future__ import annotations
from .base import collector, paginate


# ---- load balancers -----------------------------------------------------------------------

def _function_arn(arn: str) -> str:
    """Drop a version or alias: arn:...:function:NAME:live -> arn:...:function:NAME."""
    return ":".join(arn.split(":")[:7])


def _open_target_groups(elb, lb_arn: str) -> set[str]:
    """Target groups a visitor is forwarded to WITHOUT a login step. A rule that first runs
    authenticate-cognito / authenticate-oidc is not an open door."""
    groups: set[str] = set()
    for listener in paginate(elb, "describe_listeners", "Listeners", LoadBalancerArn=lb_arn):
        chains = [listener.get("DefaultActions") or []]
        try:
            chains += [r.get("Actions") or [] for r in
                       elb.describe_rules(ListenerArn=listener["ListenerArn"]).get("Rules", [])
                       if not r.get("IsDefault")]
        except Exception:  # noqa: BLE001 - network listeners have no rules
            pass
        for actions in chains:
            if any(str(a.get("Type", "")).startswith("authenticate") for a in actions):
                continue
            for a in actions:
                if a.get("Type") != "forward":
                    continue
                groups |= {t["TargetGroupArn"] for t in
                           (a.get("ForwardConfig") or {}).get("TargetGroups", [])}
                groups |= {a["TargetGroupArn"]} if a.get("TargetGroupArn") else set()
    return groups


@collector("loadbalancers")
def collect_load_balancers(ctx) -> list[dict]:
    def in_region(region: str) -> list[dict]:
        out: list[dict] = []
        elb = ctx.client("elbv2", region)
        for lb in paginate(elb, "describe_load_balancers", "LoadBalancers"):
            targets = []
            try:
                for tg_arn in sorted(_open_target_groups(elb, lb["LoadBalancerArn"])):
                    for h in elb.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]:
                        state = (h.get("TargetHealth") or {}).get("State")
                        if state in ("unused", "draining"):
                            continue
                        tid = h["Target"]["Id"]
                        targets.append({"id": _function_arn(tid) if tid.startswith("arn:") else tid,
                                        "port": h["Target"].get("Port"), "state": state})
            except Exception:  # noqa: BLE001 - keep the balancer even if its targets are unreadable
                pass
            out.append({
                "_type": "LoadBalancer", "_id": lb["LoadBalancerArn"], "Region": region,
                "Name": lb.get("LoadBalancerName"), "Kind": lb.get("Type"), "Scheme": lb.get("Scheme"),
                "VpcId": lb.get("VpcId"), "SecurityGroups": lb.get("SecurityGroups") or [],
                "DNSName": lb.get("DNSName"), "Targets": targets,
            })
        try:
            account = None
            for lb in paginate(ctx.client("elb", region), "describe_load_balancers",
                               "LoadBalancerDescriptions"):
                account = account or ctx.account()
                name = lb["LoadBalancerName"]
                out.append({
                    "_type": "LoadBalancer", "Region": region, "Name": name, "Kind": "classic",
                    "_id": f"arn:aws:elasticloadbalancing:{region}:{account}:loadbalancer/{name}",
                    "Scheme": lb.get("Scheme"), "VpcId": lb.get("VPCId"),
                    "SecurityGroups": lb.get("SecurityGroups") or [], "DNSName": lb.get("DNSName"),
                    "Targets": [{"id": i["InstanceId"]} for i in lb.get("Instances", [])],
                })
        except Exception:  # noqa: BLE001
            pass
        return out
    return ctx.per_region(in_region)


# ---- Cognito identity pools ----------------------------------------------------------------

@collector("cognito")
def collect_cognito(ctx) -> list[dict]:
    def in_region(region: str) -> list[dict]:
        out: list[dict] = []
        cog = ctx.client("cognito-identity", region)
        pools = list(paginate(cog, "list_identity_pools", "IdentityPools",
                              PaginationConfig={"PageSize": 60}))
        for p in pools:
            pid = p["IdentityPoolId"]
            try:
                d = cog.describe_identity_pool(IdentityPoolId=pid)
                roles = cog.get_identity_pool_roles(IdentityPoolId=pid).get("Roles") or {}
            except Exception:  # noqa: BLE001 - keep the others
                continue
            out.append({
                "_type": "CognitoIdentityPool", "Region": region, "Name": p.get("IdentityPoolName"),
                "_id": f"arn:aws:cognito-identity:{region}:{ctx.account()}:identitypool/{pid}",
                "PoolId": pid, "GuestAccess": bool(d.get("AllowUnauthenticatedIdentities")),
                "ClassicFlow": bool(d.get("AllowClassicFlow")),
                "GuestRole": roles.get("unauthenticated"),
            })
        return out
    return ctx.per_region(in_region)


# ---- snapshots and images shared with everyone ----------------------------------------------

def _tags(items) -> dict:
    return {t["Key"]: t["Value"] for t in items or []}


@collector("public_copies")
def collect_public_copies(ctx) -> list[dict]:
    """Only the ones shared with every AWS account; private ones are not recorded."""
    def ebs(region: str, out: list[dict]) -> None:
        ec2 = ctx.client("ec2", region)
        for s in paginate(ec2, "describe_snapshots", "Snapshots", OwnerIds=["self"],
                          RestorableByUserIds=["all"]):
            out.append({"_type": "EbsSnapshot", "_id": s["SnapshotId"], "Region": region, "Public": True,
                        "Name": s["SnapshotId"], "VolumeId": s.get("VolumeId"), "Tags": _tags(s.get("Tags"))})
        for i in ec2.describe_images(Owners=["self"],
                                     Filters=[{"Name": "is-public", "Values": ["true"]}])["Images"]:
            out.append({"_type": "MachineImage", "_id": i["ImageId"], "Region": region, "Public": True,
                        "Name": i.get("Name"), "Tags": _tags(i.get("Tags"))})

    def rds(region: str, out: list[dict]) -> None:
        c = ctx.client("rds", region)
        kinds = (("describe_db_snapshots", "DBSnapshots", "DBSnapshot",
                  c.describe_db_snapshot_attributes),
                 ("describe_db_cluster_snapshots", "DBClusterSnapshots", "DBClusterSnapshot",
                  c.describe_db_cluster_snapshot_attributes))
        for method, key, one, attributes in kinds:
            for s in paginate(c, method, key, SnapshotType="manual"):
                name = s[f"{one}Identifier"]
                attrs = attributes(**{f"{one}Identifier": name})[f"{one}AttributesResult"]
                shared = [v for a in attrs[f"{one}Attributes"] if a["AttributeName"] == "restore"
                          for v in a.get("AttributeValues", [])]
                if "all" in shared:
                    out.append({"_type": "RdsSnapshot", "_id": s[f"{one}Arn"], "Region": region,
                                "Public": True, "Name": name, "Tags": _tags(s.get("TagList"))})

    def in_region(region: str) -> list[dict]:
        out: list[dict] = []
        for read in (ebs, rds):
            try:
                read(region, out)
            except Exception:  # noqa: BLE001 - one denied service keeps the other
                pass
        return out
    return ctx.per_region(in_region)
