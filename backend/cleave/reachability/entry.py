"""Entry-point edges (v2 phase A4): what someone on the internet reaches first, and what that
leads to. Pure functions over collected records, like the rest of this package.

  internet --CAN_REACH--> load balancer --ROUTES_TO--> server or function
  internet --CAN_READ-->  a public snapshot or image, or a public bucket marked sensitive
  Cognito identity pool --CAN_ASSUME--> the role it hands to guests
"""
from __future__ import annotations
from .engine import _ports_label, sg_public_ingress

COPY_LABELS = {"EbsSnapshot": "disk snapshot", "RdsSnapshot": "database snapshot",
               "MachineImage": "machine image"}


def _edge(frm, to, rel, reason, evidence, confidence="Certain") -> dict:
    return {"frm": frm, "to": to, "rel": rel, "props": {
        "reason": reason, "evidence": evidence, "confidence": confidence,
        "discovered_by": "reachability.entry"}}


def _as_list(v) -> list:
    return v if isinstance(v, list) else [] if v is None else [v]


def load_balancer_edges(records: list[dict]) -> list[dict]:
    by_id = {r["_id"]: r for r in records}
    by_ip = {(r.get("VpcId"), r.get("PrivateIpAddress")): r["_id"] for r in records
             if r["_type"] == "Ec2Instance" and r.get("PrivateIpAddress")}
    edges = []
    for lb in (r for r in records if r["_type"] == "LoadBalancer"):
        if lb.get("Scheme") != "internet-facing":
            continue
        groups = lb.get("SecurityGroups") or []
        rules = [rule for sg in groups if sg in by_id for rule in sg_public_ingress(by_id[sg])]
        if groups and not rules:
            continue                      # its firewall lets nobody in from the internet
        ports = f"on port(s): {_ports_label(rules)}" if rules else "(no security group limits it)"
        edges.append(_edge("internet", lb["_id"], "CAN_REACH", f"internet-facing load balancer {ports}",
                           f"{lb['_id']}#Scheme+SecurityGroups"))
        for t in lb.get("Targets") or []:
            target = t["id"] if t["id"] in by_id else by_ip.get((lb.get("VpcId"), t["id"]))
            if target:
                edges.append(_edge(lb["_id"], target, "ROUTES_TO",
                                   "the load balancer forwards visitors here with no login step",
                                   f"{lb['_id']}#Targets"))
    return edges


def _guest_trust(role: dict, pool_id: str) -> bool:
    """Does the role's trust policy accept a guest of this identity pool? The two keys that
    decide it are `aud` (which pool) and `amr` (guest or signed in)."""
    for st in _as_list((role.get("TrustPolicy") or {}).get("Statement")):
        pr = st.get("Principal")
        if st.get("Effect") != "Allow" or not isinstance(pr, dict) or \
                "cognito-identity.amazonaws.com" not in _as_list(pr.get("Federated")):
            continue
        wanted = {"aud": [], "amr": []}
        for block in (st.get("Condition") or {}).values():
            for key, value in (block or {}).items():
                name = key.lower().rsplit(":", 1)[-1]
                if name in wanted:
                    wanted[name] += [str(v) for v in _as_list(value)]
        if (not wanted["aud"] or pool_id in wanted["aud"]) and \
                (not wanted["amr"] or "unauthenticated" in wanted["amr"]):
            return True
    return False


def cognito_edges(records: list[dict]) -> list[dict]:
    by_id = {r["_id"]: r for r in records}
    edges = []
    for pool in (r for r in records if r["_type"] == "CognitoIdentityPool"):
        role = by_id.get(pool.get("GuestRole") or "")
        if not (pool.get("GuestAccess") and role and _guest_trust(role, pool["PoolId"])):
            continue
        # In the default flow AWS limits which services a guest may use whatever the role
        # says. The older "classic" flow has no such limit.
        sure = bool(pool.get("ClassicFlow"))
        edges.append(_edge(pool["_id"], role["_id"], "CAN_ASSUME",
                           "the identity pool gives this role's credentials to anyone, with no login"
                           + ("" if sure else " (AWS limits which services a guest may use)"),
                           f"{pool['_id']}#GuestAccess+GuestRole;{role['_id']}#TrustPolicy",
                           "Certain" if sure else "Possible"))
    return edges


def public_data_edges(records: list[dict]) -> list[dict]:
    from ..paths.endpoints import bucket_public_reason
    from ..paths.ranking import sensitive_reason
    edges = []
    for r in records:
        if r["_type"] in COPY_LABELS and r.get("Public"):
            edges.append(_edge("internet", r["_id"], "CAN_READ",
                               f"this {COPY_LABELS[r['_type']]} is shared with every AWS account, "
                               "so anyone can copy it and read what is inside",
                               f"{r['_id']}#Public"))
        elif r["_type"] == "S3Bucket" and sensitive_reason(r["_id"], r):
            # A public bucket is already a starting point for what it leads to. When the data
            # in it is the prize, the bucket is the end of the route, so it needs a beginning.
            why = bucket_public_reason(r)
            if why:
                edges.append(_edge("internet", r["_id"], "CAN_READ", why,
                                   f"{r['_id']}#Policy/Acl/PublicAccessBlock"))
    return edges


def compute_entry_edges(records: list[dict]) -> list[dict]:
    return load_balancer_edges(records) + cognito_edges(records) + public_data_edges(records)
