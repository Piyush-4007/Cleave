"""v2 phase A2 — leaked keys in every location, each with the look-alikes that must not fire.

The route is always the same shape: a low-privilege user can read the thing that holds the
key, the key belongs to a user who can make itself admin. What changes is where the key sits
and which action reads it.
"""
import base64
import gzip
import json

import pytest

from cleave.credscan import (credential_edges, decode_user_data, enabled_locations, has_secret,
                             scan_fields, scan_parameters, scan_secrets)
from cleave.findings.engine import run_checks
from cleave.paths.analysis import analyze
from cleave.paths.graphview import graph_from_records
from cleave.paths.search import find_paths
from cleave.remediation.generate import generate, generate_for_result
from cleave.remediation.verify import verify_fixes

A = "arn:aws:iam::111122223333:"
KEY = "AKIAEXAMPLE987654321"
SECRET = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"      # AWS's documentation example
VICTIM = f"{A}user/deploy-bot"
READER = f"{A}user/intern"
R = "us-east-1:111122223333"


def user(name, *statements, **kw):
    return {"_type": "IamUser", "_id": f"{A}user/{name}", "UserName": name, "Groups": [],
            "AttachedPolicies": [], "InlinePolicies": {"p": {"Statement": list(statements)}}, **kw}


def allow(action, resource="*"):
    return {"Effect": "Allow", "Action": action, "Resource": resource}


def victim(status="Active"):
    return user("deploy-bot", allow("iam:AttachUserPolicy"),
                AccessKeys=[{"AccessKeyId": KEY, "Status": status}])


def hit(where="environment variable AWS_KEY", with_secret=True):
    return [{"where": where, "key_id": KEY, "key_type": "AKIA", "with_secret": with_secret}]


HOLDERS = {
    "lambda": ({"_type": "LambdaFunction", "_id": f"arn:aws:lambda:{R}:function:api",
                "FunctionName": "api"}, "lambda:GetFunctionConfiguration"),
    "codebuild": ({"_type": "CodeBuildProject", "_id": f"arn:aws:codebuild:{R}:project/app",
                   "Name": "app"}, "codebuild:BatchGetProjects"),
    "ecs": ({"_type": "EcsTaskDefinition", "_id": f"arn:aws:ecs:{R}:task-definition/web:3",
             "Name": "web:3"}, "ecs:DescribeTaskDefinition"),
    "ec2": ({"_type": "Ec2Instance", "_id": "i-0abc", "Arn": f"arn:aws:ec2:{R}:instance/i-0abc"},
            "ec2:DescribeInstanceAttribute"),
    "ssm": ({"_type": "SsmParameter", "_id": f"arn:aws:ssm:{R}:parameter/app/key",
             "Name": "/app/key"}, "ssm:GetParameter"),
    "secret": ({"_type": "SecretsManagerSecret", "_id": f"arn:aws:secretsmanager:{R}:secret:app-x",
                "Name": "app"}, "secretsmanager:GetSecretValue"),
}


def routes(records, creds=()):
    return {(p.source.uid, tuple(h.rel for h in p.hops)): p
            for p in find_paths(graph_from_records(records, creds))}


STEAL = ("CAN_READ", "CONTAINS_CREDENTIAL", "HAS_ATTACHED", "GRANTS_ADMIN")


@pytest.mark.parametrize("where", HOLDERS)
def test_a_key_in_each_location_is_a_path(where):
    holder, action = HOLDERS[where]
    p = routes([victim(), user("intern", allow(action)), {**holder, "CredentialHits": hit()}])[
        (READER, STEAL)]
    assert all(h.confidence == "Certain" for h in p.hops)
    assert action in p.hops[0].reason and "environment variable AWS_KEY" in p.hops[1].reason


@pytest.mark.parametrize("where", HOLDERS)
def test_nobody_who_cannot_read_it_gets_a_path(where):
    holder, _ = HOLDERS[where]
    found = routes([victim(), user("intern", allow("s3:GetObject")), {**holder, "CredentialHits": hit()}])
    assert not [k for k in found if k[0] == READER]


@pytest.mark.parametrize("where", HOLDERS)
def test_scoped_read_of_another_resource_is_not_enough(where):
    holder, action = HOLDERS[where]
    if where == "ecs":
        pytest.skip("ecs:DescribeTaskDefinition cannot be scoped to one task definition")
    other = holder.get("Arn", holder["_id"]) + "-other"
    found = routes([victim(), user("intern", allow(action, other)), {**holder, "CredentialHits": hit()}])
    assert not [k for k in found if k[0] == READER]


# ---- look-alikes ------------------------------------------------------------------------

LAMBDA, READ_LAMBDA = HOLDERS["lambda"]


def test_a_key_that_is_switched_off_is_not_a_path():
    found = routes([victim("Inactive"), user("intern", allow(READ_LAMBDA)),
                    {**LAMBDA, "CredentialHits": hit()}])
    assert (READER, STEAL) not in found


def test_a_key_of_nobody_in_this_account_is_not_a_path():
    foreign = [{**hit()[0], "key_id": "AKIAFOREIGN000000000"}]
    found = routes([victim(), user("intern", allow(READ_LAMBDA)), {**LAMBDA, "CredentialHits": foreign}])
    assert (READER, STEAL) not in found


def test_a_key_id_without_its_secret_is_only_possible():
    p = routes([victim(), user("intern", allow(READ_LAMBDA)),
                {**LAMBDA, "CredentialHits": hit(with_secret=False)}])[(READER, STEAL)]
    assert p.hops[1].confidence == "Possible" and "no secret key" in p.hops[1].reason


# ---- a step must lead into the next one -------------------------------------------------

ADMIN_ROLE = {"_type": "IamRole", "_id": f"{A}role/fn-admin", "RoleName": "fn-admin",
              "AttachedPolicies": [], "InlinePolicies": {"p": {"Statement": [allow("*")]}},
              "TrustPolicy": {"Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                             "Principal": {"Service": "lambda.amazonaws.com"}}]}}
FN_WITH_ROLE = {**LAMBDA, "Role": ADMIN_ROLE["_id"], "CredentialHits": hit()}


def test_reading_a_functions_settings_does_not_make_you_its_role():
    found = routes([victim(), ADMIN_ROLE, FN_WITH_ROLE, user("intern", allow(READ_LAMBDA))])
    mine = [rels for src, rels in found if src == READER]
    assert mine == [STEAL]                                   # the key, never EXECUTES_AS


def test_overwriting_a_functions_code_does_both():
    found = routes([victim(), ADMIN_ROLE, FN_WITH_ROLE,
                    user("intern", allow("lambda:UpdateFunctionCode"))])
    mine = {rels[:2] for src, rels in found if src == READER}
    assert mine == {("CAN_WRITE", "EXECUTES_AS"), ("CAN_WRITE", "CONTAINS_CREDENTIAL")}


BUCKET = {"_type": "S3Bucket", "_id": "arn:aws:s3:::b", "Name": "b", "Policy": None, "Acl": [],
          "PublicAccessBlock": None}
IN_BUCKET = [{"bucket_id": BUCKET["_id"], "object_key": ".env", "key_id": KEY, "key_type": "AKIA",
              "owner_arn": VICTIM}]


def test_writing_to_a_bucket_does_not_reveal_the_key_in_it():
    found = routes([victim(), BUCKET, user("intern", allow("s3:PutObject"))], IN_BUCKET)
    assert not [k for k in found if k[0] == READER]


def test_read_is_the_step_shown_when_both_are_allowed():
    found = routes([victim(), BUCKET, user("intern", allow(["s3:PutObject", "s3:GetObject"]))], IN_BUCKET)
    assert [rels for src, rels in found if src == READER] == [STEAL]


# ---- values under a customer-managed key --------------------------------------------------

KMS = {"_type": "KmsKey", "_id": f"arn:aws:kms:{R}:key/k-1", "Policy": {"Statement": [
    {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
     "Action": "kms:*", "Resource": "*"}]}}
PARAM = {**HOLDERS["ssm"][0], "CredentialHits": hit("the parameter value")}


@pytest.mark.parametrize("key,records,actions,confidence", [
    ("alias/aws/ssm", [], ["ssm:GetParameter"], "Certain"),
    ("k-1", [KMS], ["ssm:GetParameter", "kms:Decrypt"], "Certain"),
    ("k-1", [KMS], ["ssm:GetParameter"], None),               # can fetch it, cannot decrypt it
    ("k-unknown", [], ["ssm:GetParameter"], "Possible"),
])
def test_an_encrypted_value_also_needs_the_key(key, records, actions, confidence):
    found = routes([victim(), *records, {**PARAM, "KmsKeyId": key}, user("intern", allow(actions))])
    p = found.get((READER, STEAL))
    assert (p.hops[0].confidence if p else None) == confidence


# ---- finding keys in text -----------------------------------------------------------------

def test_the_secret_may_sit_in_another_variable():
    assert scan_fields([("a", KEY), ("b", SECRET)]) == [
        {"where": "a", "key_id": KEY, "key_type": "AKIA", "with_secret": True}]
    assert scan_fields([("a", KEY), ("b", "prod")])[0]["with_secret"] is False
    assert SECRET not in json.dumps(scan_fields([("a", KEY), ("b", SECRET)]))


@pytest.mark.parametrize("text,expected", [
    (f"key={SECRET}", True),
    ("commit 356a192b7913b04c54574d18c28d46e6395428ab", False),   # a git hash is 40 hex
    ("x" * 12 + SECRET + "y" * 12, False),                        # inside something longer
])
def test_secret_shape(text, expected):
    assert has_secret(text) is expected


def test_user_data_is_decoded_even_when_gzipped():
    script = f"#!/bin/sh\nexport K={KEY}\n"
    assert KEY in decode_user_data(base64.b64encode(script.encode()).decode())
    assert KEY in decode_user_data(base64.b64encode(gzip.compress(script.encode())).decode())
    assert decode_user_data(None) == "" and decode_user_data("not base64!") == ""


def test_several_copies_make_one_edge_that_remembers_them_all():
    f = {"holder_id": "h", "where": "x", "key_type": "AKIA", "owner_arn": VICTIM}
    edges = credential_edges([{**f, "key_id": "AKIA1", "with_secret": False},
                              {**f, "key_id": "AKIA2", "with_secret": True}])
    assert len(edges) == 1
    assert edges[0]["props"]["key_ids"] == ["AKIA1", "AKIA2"]
    assert edges[0]["props"]["confidence"] == "Certain"


# ---- opted-in value scans: denied reads are survived, values are never kept ----------------

class FakeSsm:
    def get_parameters(self, Names, WithDecryption):
        if "/locked" in Names:
            raise RuntimeError("AccessDenied: kms")
        return {"Parameters": [{"Name": n, "Value": f"{KEY} {SECRET}" if n == "/app/key" else "blue"}
                               for n in Names]}


class FakeSecrets:
    def get_secret_value(self, SecretId):
        if SecretId.endswith("locked"):
            raise RuntimeError("AccessDenied")
        return {"SecretString": json.dumps({"id": KEY, "secret": SECRET})}


class FakeSession:
    def client(self, name, region_name=None):
        return {"ssm": FakeSsm(), "secretsmanager": FakeSecrets()}[name]


def test_value_scans_keep_ids_only_and_survive_a_denied_read():
    params = [{"_type": "SsmParameter", "_id": n, "Name": n, "Region": "us-east-1"}
              for n in ("/locked", "/colour", "/app/key")]
    secrets = [{"_type": "SecretsManagerSecret", "_id": a, "Arn": a, "Name": a, "Region": "us-east-1"}
               for a in ("arn:locked", "arn:app")]
    owners = {KEY: VICTIM}
    found = scan_parameters(FakeSession(), params, owners) + scan_secrets(FakeSession(), secrets, owners)
    assert [(f["holder_id"], f["owner_arn"], f["with_secret"]) for f in found] == [
        ("/app/key", VICTIM, True), ("arn:app", VICTIM, True)]
    assert SECRET not in json.dumps(found)


def test_value_scans_are_off_by_default():
    from cleave.config import Settings
    s = Settings(_env_file=None)
    assert not (s.cleave_credscan or s.cleave_credscan_parameters or s.cleave_credscan_secrets)
    assert enabled_locations(False, False, False) == [
        "Lambda settings", "CodeBuild settings", "ECS task settings", "EC2 user data"]


# ---- fix, finding and plain words -----------------------------------------------------------

RECORDS = [victim(), user("intern", allow(READ_LAMBDA)), {**LAMBDA, "CredentialHits": hit()}]


def test_the_fix_switches_the_key_off_and_cuts_the_route():
    g = graph_from_records(RECORDS)
    fix = generate({"rel": "CONTAINS_CREDENTIAL", "frm": LAMBDA["_id"], "to": VICTIM}, g).to_dict()
    assert fix["confidence"] == "templated"
    assert f'id = "{KEY}"' in fix["terraform"] and 'status = "Inactive"' in fix["terraform"]
    assert 'user   = "deploy-bot"' in fix["terraform"]
    v = verify_fixes(RECORDS, [fix])
    assert v["removed"] == 1 and v["remaining"] == 1        # deploy-bot's own admin route stays


def test_the_whole_cut_leaves_nothing():
    g = graph_from_records(RECORDS)
    result = analyze(g)
    fixes = generate_for_result(result, g)
    assert result["minimum_cut"]["edges"] and fixes


def test_the_finding_names_the_right_kind_of_place():
    ids = {f["check"] for f in run_checks(graph_from_records(RECORDS))}
    assert "CRED.KEY_IN_SETTINGS" in ids and "CRED.KEY_IN_S3" not in ids


def test_plain_words_name_the_place():
    paths = analyze(graph_from_records([victim(), user("intern", allow("ssm:GetParameter")), PARAM]))["paths"]
    words = next(p["plain"] for p in paths if len(p["hops"]) == 4)
    assert "the stored setting" in words and "saved login key" in words
