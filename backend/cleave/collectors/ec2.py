"""EC2 collector — instances, public IPs, instance profiles, IMDS settings.
Regional. Reads and normalises only."""
from __future__ import annotations
from .base import collector, paginate
from ..credscan import decode_user_data, scan_fields


def _user_data_hits(ec2, instance_id: str) -> list[dict]:
    """Key IDs in the instance's startup script. The script itself is never kept."""
    try:
        data = ec2.describe_instance_attribute(InstanceId=instance_id, Attribute="userData")
    except Exception:  # noqa: BLE001 - keep the instance even if this read is denied
        return []
    text = decode_user_data((data.get("UserData") or {}).get("Value"))
    return scan_fields([("the startup script (user data)", text)])


@collector("ec2")
def collect(ctx) -> list[dict]:
    def in_region(region: str) -> list[dict]:
        out: list[dict] = []
        try:
            ec2 = ctx.client("ec2", region)
            for res in paginate(ec2, "describe_instances", "Reservations"):
                for i in res.get("Instances", []):
                    if i.get("State", {}).get("Name") == "terminated":
                        continue
                    owner = res.get("OwnerId")
                    out.append({
                        "_type": "Ec2Instance", "_id": i["InstanceId"], "Region": region,
                        "InstanceId": i["InstanceId"], "InstanceType": i.get("InstanceType"),
                        "State": i.get("State", {}).get("Name"),
                        "PublicIpAddress": i.get("PublicIpAddress"),
                        "PrivateIpAddress": i.get("PrivateIpAddress"),
                        "PublicDnsName": i.get("PublicDnsName") or None,
                        "SubnetId": i.get("SubnetId"), "VpcId": i.get("VpcId"),
                        "SecurityGroups": [g["GroupId"] for g in i.get("SecurityGroups", [])],
                        "IamInstanceProfile": (i.get("IamInstanceProfile") or {}).get("Arn"),
                        "ImdsHttpTokens": (i.get("MetadataOptions") or {}).get("HttpTokens"),
                        "ImageId": i.get("ImageId"),
                        "Arn": (f"arn:aws:ec2:{region}:{owner}:instance/{i['InstanceId']}"
                                if owner else None),
                        "CredentialHits": _user_data_hits(ec2, i["InstanceId"]),
                    })
            for v in paginate(ec2, "describe_volumes", "Volumes"):
                out.append({
                    "_type": "EbsVolume", "_id": v["VolumeId"], "Region": region,
                    "VolumeId": v["VolumeId"], "State": v.get("State"),
                    "Size": v.get("Size"), "VolumeType": v.get("VolumeType"),
                    "Encrypted": v.get("Encrypted"),
                    "AttachedTo": [a.get("InstanceId") for a in v.get("Attachments", [])],
                })
            out.append({
                "_type": "EbsDefaults", "_id": f"account:ebs-defaults:{region}", "Region": region,
                "EncryptionByDefault": ec2.get_ebs_encryption_by_default()
                .get("EbsEncryptionByDefault"),
            })
            for a in ec2.describe_addresses().get("Addresses", []):
                out.append({
                    "_type": "ElasticIp", "_id": a.get("AllocationId") or a["PublicIp"],
                    "Region": region, "PublicIp": a.get("PublicIp"),
                    "Associated": bool(a.get("AssociationId")),
                    "InstanceId": a.get("InstanceId"),
                })
            for n in paginate(ec2, "describe_nat_gateways", "NatGateways"):
                if n.get("State") in ("deleted", "failed"):
                    continue
                out.append({
                    "_type": "NatGateway", "_id": n["NatGatewayId"], "Region": region,
                    "State": n.get("State"), "SubnetId": n.get("SubnetId"),
                    "VpcId": n.get("VpcId"),
                })
        except Exception:  # noqa: BLE001 - skip disabled/failed regions, keep going
            pass  # keep what this region yielded before the failure
        return out

    return ctx.per_region(in_region)
