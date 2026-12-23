"""v2 phase A4 - ways in from the internet, each with the look-alikes that must not fire."""
import pytest

from cleave.findings.engine import run_checks  # noqa: F401 - registers the checks
from cleave.paths.analysis import analyze
from cleave.paths.graphview import graph_from_records
from cleave.paths.search import find_paths
from cleave.remediation.generate import generate

A, R = "arn:aws:iam::111122223333:", "us-east-1:111122223333"
FULL = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
PII = {"DataClassification": "pii"}


def role(name, principal, doc=FULL, condition=None):
    st = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRoleWithWebIdentity"
          if "Federated" in principal else "sts:AssumeRole"}
    if condition:
        st["Condition"] = condition
    return {"_type": "IamRole", "_id": f"{A}role/{name}", "RoleName": name, "AttachedPolicies": [],
            "InlinePolicies": {"p": doc}, "TrustPolicy": {"Statement": [st]}}


FN_ROLE = role("fn", {"Service": "lambda.amazonaws.com"})
FN = {"_type": "LambdaFunction", "_id": f"arn:aws:lambda:{R}:function:web", "FunctionName": "web",
      "Role": FN_ROLE["_id"], "FunctionUrlAuthType": None, "ResourcePolicy": {}}


def sg(cidr, uid="sg-lb"):
    return {"_type": "SecurityGroup", "_id": uid, "GroupName": uid, "IngressRules": [
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": cidr}]}]}


def lb(**kw):
    return {"_type": "LoadBalancer", "_id": f"arn:aws:elasticloadbalancing:{R}:loadbalancer/app/w/1",
            "Name": "w", "Scheme": "internet-facing", "VpcId": "vpc-1", "SecurityGroups": ["sg-lb"],
            "Targets": [{"id": FN["_id"]}], **kw}


def external(records):
    return [p for p in find_paths(graph_from_records(records)) if p.source.kind == "EXTERNAL"]


# ---- load balancers ----------------------------------------------------------------------

def test_internet_to_load_balancer_to_function_to_admin():
    (p,) = external([lb(), sg("0.0.0.0/0"), FN, FN_ROLE])
    assert [h.rel for h in p.hops][:3] == ["CAN_REACH", "ROUTES_TO", "EXECUTES_AS"]
    assert p.hops[0].confidence == "Certain"
    assert p.hops[2].confidence == "Possible" and "flaw" in p.hops[2].reason   # reached, not owned


@pytest.mark.parametrize("records", [
    [lb(Scheme="internal"), sg("0.0.0.0/0")],               # not on the internet
    [lb(), sg("10.0.0.0/8")],                                # firewall lets no stranger in
    [lb(Targets=[]), sg("0.0.0.0/0")],                       # nothing behind it (or a login first)
])
def test_load_balancers_that_are_not_a_way_in(records):
    assert external([*records, FN, FN_ROLE]) == []


def test_a_target_given_by_address_is_matched_inside_its_own_network():
    prof = {"_type": "IamInstanceProfile", "_id": f"{A}instance-profile/p", "Roles": [f"{A}role/ec2"]}
    box = {"_type": "Ec2Instance", "_id": "i-1", "PrivateIpAddress": "10.0.0.5", "VpcId": "vpc-1",
           "IamInstanceProfile": prof["_id"]}
    rest = [prof, role("ec2", {"Service": "ec2.amazonaws.com"}), sg("0.0.0.0/0")]
    balancer = lb(Targets=[{"id": "10.0.0.5"}])
    assert external([balancer, box, *rest])
    assert external([balancer, {**box, "VpcId": "vpc-2"}, *rest]) == []   # same address, other network


def test_login_rules_are_not_open_doors():
    from cleave.collectors.entrypoints import _open_target_groups

    class Elb:
        def get_paginator(self, _):
            forward = lambda arn: {"Type": "forward", "TargetGroupArn": arn}   # noqa: E731
            listeners = [{"ListenerArn": "l", "DefaultActions": [{"Type": "authenticate-oidc"}, forward("tg-login")]}]
            return type("P", (), {"paginate": lambda s, **k: [{"Listeners": listeners}]})()

        def describe_rules(self, ListenerArn):
            return {"Rules": [{"IsDefault": False, "Actions": [{"Type": "forward", "TargetGroupArn": "tg-open"}]}]}

    assert _open_target_groups(Elb(), "x") == {"tg-open"}


# ---- function URLs --------------------------------------------------------------------------

def url_policy(**st):
    return {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunctionUrl",
                           "Condition": {"StringEquals": {"lambda:FunctionUrlAuthType": "NONE"}}, **st}]}


VIA_URL = {"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction",
           "Condition": {"Bool": {"lambda:InvokedViaFunctionUrl": "true"}}}
BOTH = {"Statement": [*url_policy()["Statement"], VIA_URL]}


def test_a_url_from_before_the_two_permission_rule_is_kept():
    fn = {**FN, "FunctionUrlAuthType": "NONE", "ResourcePolicy": url_policy()}
    assert external([{**fn, "FunctionUrlCreated": "2024-03-01T00:00:00Z"}, FN_ROLE])
    assert external([{**fn, "FunctionUrlCreated": "2026-12-23T00:00:00Z"}, FN_ROLE]) == []


@pytest.mark.parametrize("auth,policy,is_entry", [
    ("NONE", BOTH, True),
    ("NONE", url_policy(), False),                                         # one of the two: 403
    (None, {"Statement": VIA_URL}, False),                                 # no URL to come through
    ("NONE", None, True),                                                  # unreadable: over-report
    ("NONE", {}, False),                                                   # AWS answers 403
    ("NONE", url_policy(Principal={"AWS": "111122223333"}), False),
    ("NONE", url_policy(Condition={"StringEquals": {"aws:PrincipalOrgID": "o-1"}}), False),
    ("AWS_IAM", BOTH, False),
    (None, {"Statement": {"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction"}}, True),
    (None, {"Statement": {"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction",
                          "Condition": {"StringEquals": {"aws:SourceAccount": "1"}}}}, False),
])
def test_who_can_really_call_a_function(auth, policy, is_entry):
    found = external([{**FN, "FunctionUrlAuthType": auth, "ResourcePolicy": policy}, FN_ROLE])
    assert bool(found) is is_entry
    assert all(p.hops[0].confidence == "Possible" for p in found)


# ---- API Gateway: must be deployed and not private ---------------------------------------------

def test_an_api_nobody_deployed_has_no_public_routes():
    from cleave.collectors.apigateway import collect

    def run(stages, types=("REGIONAL",)):
        class Rest:
            def get_paginator(self, m):
                data = {"get_rest_apis": {"items": [{"id": "a", "name": "n", "endpointConfiguration": {"types": list(types)}}]},
                        "get_resources": {"items": [{"id": "r", "path": "/x", "resourceMethods": {"GET": {}}}]}}[m]
                return type("P", (), {"paginate": lambda s, **k: [data]})()

            def get_method(self, **_):
                return {"authorizationType": "NONE"}

            def get_integration(self, **_):
                return {"uri": f"x/{FN['_id']}/invocations"}

            def get_stages(self, **_):
                return {"item": stages}

        class Ctx:
            def client(self, name, region):
                if name != "apigateway":
                    raise RuntimeError("no v2")
                return Rest()

            def per_region(self, f):
                return f("us-east-1")
        (rec,) = collect(Ctx())
        return rec["PublicRoutes"], rec["PublicRouteTargets"]

    assert run([{"stageName": "prod"}]) == (["GET /x"], [{"route": "GET /x", "lambda": FN["_id"]}])
    assert run([]) == ([], [])
    assert run([{"stageName": "prod"}], types=("PRIVATE",)) == ([], [])


# ---- Cognito guests ------------------------------------------------------------------------------

POOL = {"_type": "CognitoIdentityPool", "_id": f"arn:aws:cognito-identity:{R}:identitypool/us-east-1:p1",
        "Name": "app", "PoolId": "us-east-1:p1", "GuestAccess": True, "ClassicFlow": True,
        "GuestRole": f"{A}role/guest"}


def guest(aud="us-east-1:p1", amr="unauthenticated"):
    return role("guest", {"Federated": "cognito-identity.amazonaws.com"}, condition={
        "StringEquals": {"cognito-identity.amazonaws.com:aud": aud},
        "ForAnyValue:StringLike": {"cognito-identity.amazonaws.com:amr": amr}})


def test_guest_credentials_are_a_way_in():
    (p,) = external([POOL, guest()])
    assert p.hops[0].rel == "CAN_ASSUME" and p.hops[0].confidence == "Certain"
    (p,) = external([{**POOL, "ClassicFlow": False}, guest()])
    assert p.hops[0].confidence == "Possible" and "limits which services" in p.hops[0].reason


@pytest.mark.parametrize("pool,trust", [
    ({**POOL, "GuestAccess": False}, guest()),
    (POOL, guest(aud="us-east-1:other")),                       # role belongs to another pool
    (POOL, guest(amr="authenticated")),                         # signed-in users only
    ({**POOL, "GuestRole": None}, guest()),
])
def test_identity_pools_that_let_no_stranger_in(pool, trust):
    assert external([pool, trust]) == []


# ---- public copies of data --------------------------------------------------------------------------

@pytest.mark.parametrize("label", ["EbsSnapshot", "RdsSnapshot", "MachineImage"])
def test_a_public_copy_of_sensitive_data(label):
    copy = {"_type": label, "_id": "snap-1", "Name": "nightly", "Public": True, "Tags": PII}
    (p,) = external([copy])
    assert [h.rel for h in p.hops] == ["CAN_READ"] and p.sink.kind == "SENSITIVE_DATA"
    assert external([{**copy, "Public": False}]) == []
    assert external([{**copy, "Tags": {}}]) == []                 # a finding, but no known prize
    g = graph_from_records([copy])
    fix = generate({"rel": "CAN_READ", "frm": "internet", "to": "snap-1"}, g)
    assert fix.confidence == "guidance" and "aws " in fix.note and "snap" in fix.note + fix.title


def test_a_public_bucket_of_sensitive_data_is_itself_a_path():
    b = {"_type": "S3Bucket", "_id": "arn:aws:s3:::pii", "Name": "pii", "Acl": [], "Tags": PII,
         "PublicAccessBlock": None, "Policy": {"Statement": [
             {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "*"}]}}
    (p,) = external([b])
    assert p.source.uid == "internet" and p.length == 1
    result = analyze(graph_from_records([b]))
    assert "They can copy or read everything in the storage bucket pii" in result["paths"][0]["plain"]
    assert external([{**b, "Policy": None}]) == [] and external([{**b, "Tags": {}}]) == []


def test_reaching_a_server_is_not_owning_it():
    prof = {"_type": "IamInstanceProfile", "_id": f"{A}instance-profile/p", "Roles": [f"{A}role/ec2"]}
    box = {"_type": "Ec2Instance", "_id": "i-1", "PublicIpAddress": "1.2.3.4", "SubnetId": "s", "VpcId": "v",
           "SecurityGroups": ["sg-lb"], "IamInstanceProfile": prof["_id"]}
    rt = {"_type": "RouteTable", "_id": "rtb", "VpcId": "v", "Associations": [{"SubnetId": "s"}],
          "Routes": [{"DestinationCidrBlock": "0.0.0.0/0", "GatewayId": "igw-1"}]}
    (p,) = external([box, prof, rt, sg("0.0.0.0/0"), role("ec2", {"Service": "ec2.amazonaws.com"})])
    assert [(h.rel, h.confidence) for h in p.hops[:2]] == [
        ("CAN_REACH", "Certain"), ("HAS_INSTANCE_PROFILE", "Possible")]
