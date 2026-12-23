import runpy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.aws.client import AwsError
from collectors.runtime import CollectionError
from tests.fakes import FakeAws, set_env


FOLDER = Path(__file__).parent
REGION = "us-east-1"
CONFIG = {"name": "integration", "regions": [REGION], "records": None}
ZONE = {"id": "zone-hcp-slot", "kind": "zone", "zone": "hcp-slot", "select": "subnet-tag",
        "tag": "seaplane.io/hcp-slot", "instanced": "tag-value", "expect-instances": 2,
        "expect-members": 2, "region": None}
CIDR_ZONE = {"id": "zone-regional", "kind": "zone", "zone": "regional", "select": "cidr",
             "cidrs": ["10.9.0.0/16"], "region": None}
FLOW = {"id": "flow-slot", "kind": "flow", "from": "hcp-slot", "to": "hcp-slot",
        "instances": "different", "expect": "deny", "enforced-by": "network-acl", "region": None}
PROVENANCE = {"local": True, "file": "network-zones.yaml"}


def subnet(identifier, cidr, tags):
    return {"SubnetId": identifier, "CidrBlock": cidr,
            "Tags": [{"Key": key, "Value": value} for key, value in tags.items()]}


def entry(number, action, cidr, egress, protocol="-1"):
    return {"RuleNumber": number, "RuleAction": action, "Protocol": protocol,
            "CidrBlock": cidr, "Egress": egress}


def acl(identifier, subnets, rules, default=False):
    entries = [entry(*rule, egress) for rule in rules for egress in (False, True)]
    return {"NetworkAclId": identifier, "IsDefault": default,
            "Associations": [{"SubnetId": name} for name in subnets],
            "Entries": entries + [entry(32767, "deny", "0.0.0.0/0", False), entry(32767, "deny", "0.0.0.0/0", True)]}


SLOT_RULES = [(100, "allow", "10.1.0.0/22"), (210, "deny", "10.1.0.0/16"), (300, "allow", "0.0.0.0/0")]
SUBNETS = [
    subnet("subnet-a", "10.1.0.0/24", {"seaplane.io/hcp-slot": "01"}),
    subnet("subnet-b", "10.1.1.0/24", {"seaplane.io/hcp-slot": "01"}),
    subnet("subnet-c", "10.1.4.0/24", {"seaplane.io/hcp-slot": "02"}),
    subnet("subnet-platform", "10.0.0.0/18", {"kubernetes.io/cluster/mc01": "owned"}),
]
ACLS = [
    acl("acl-01", ["subnet-a", "subnet-b"], SLOT_RULES),
    acl("acl-02", ["subnet-c"], SLOT_RULES),
    acl("acl-default", ["subnet-platform"], [], default=True),
]


def aws_with(subnets=None, acls=None):
    return FakeAws({("ec2", "describe-subnets", REGION): {"Subnets": SUBNETS if subnets is None else subnets},
                    ("ec2", "describe-network-acls", REGION): {"NetworkAcls": ACLS if acls is None else acls}})


class ZoneCollectionTests(unittest.TestCase):
    def setUp(self):
        self.collect = runpy.run_path(str(FOLDER / "collect"))["collect"]
        self.enterContext(set_env(RSC_CHECK="aws-network-zone-filter-rules", RSC_DATE=None))

    def gather(self, aws, entries=(ZONE, FLOW)):
        register = {"entries": list(entries), "provenance": PROVENANCE}
        return self.collect("example", config=CONFIG, aws=aws, register=register)

    def test_subnets_group_into_zone_instances_with_their_own_rules(self):
        evidence = self.gather(aws_with())
        self.assertEqual(evidence["target"], "example")
        self.assertNotIn("covers_date", evidence)
        zones = evidence["regions"][0]["zones"]
        self.assertEqual([(row["zone"], row["instance"]) for row in zones], [("hcp-slot", "01"), ("hcp-slot", "02")])
        self.assertEqual([member["subnet"] for member in zones[0]["members"]], ["subnet-a", "subnet-b"])
        self.assertEqual([acl["id"] for acl in zones[0]["acls"]], ["acl-01"])
        self.assertEqual(zones[0]["acls"][0]["associated"], ["subnet-a", "subnet-b"])

    def test_untagged_subnets_and_the_implicit_final_deny_are_excluded(self):
        zones = self.gather(aws_with())["regions"][0]["zones"]
        members = {member["subnet"] for row in zones for member in row["members"]}
        self.assertNotIn("subnet-platform", members)
        numbers = [rule["number"] for rule in zones[0]["acls"][0]["ingress"]]
        self.assertEqual(numbers, [100, 210, 300])

    def test_rules_are_ordered_and_split_by_direction(self):
        shuffled = [acl("acl-01", ["subnet-a", "subnet-b"],
                        [(300, "allow", "0.0.0.0/0"), (100, "allow", "10.1.0.0/22")]),
                    acl("acl-02", ["subnet-c"], SLOT_RULES), ACLS[2]]
        rules = self.gather(aws_with(acls=shuffled))["regions"][0]["zones"][0]["acls"][0]
        self.assertEqual([rule["number"] for rule in rules["ingress"]], [100, 300])
        self.assertEqual([rule["number"] for rule in rules["egress"]], [100, 300])

    def test_a_cluster_tagged_member_is_recorded(self):
        tagged = [subnet("subnet-a", "10.1.0.0/24",
                         {"seaplane.io/hcp-slot": "01", "kubernetes.io/cluster/mc01": "owned"})]
        acls = [acl("acl-01", ["subnet-a"], SLOT_RULES)]
        zones = self.gather(aws_with(subnets=tagged, acls=acls))["regions"][0]["zones"]
        self.assertTrue(zones[0]["members"][0]["cluster_tagged"])

    def test_ipv6_rules_are_counted_rather_than_judged(self):
        ipv6 = {"RuleNumber": 120, "RuleAction": "allow", "Protocol": "-1",
                "Ipv6CidrBlock": "::/0", "Egress": False}
        mixed = acl("acl-01", ["subnet-a", "subnet-b"], SLOT_RULES)
        mixed["Entries"].append(ipv6)
        first = self.gather(aws_with(acls=[mixed, ACLS[1], ACLS[2]]))["regions"][0]["zones"][0]["acls"][0]
        self.assertEqual(first["excluded_rules"], 1)
        self.assertEqual([rule["number"] for rule in first["ingress"]], [100, 210, 300])

    def test_the_default_access_control_list_is_reported_as_default(self):
        fallen = [acl("acl-default", ["subnet-a", "subnet-b", "subnet-c"], SLOT_RULES, default=True)]
        zones = self.gather(aws_with(acls=fallen))["regions"][0]["zones"]
        self.assertTrue(zones[0]["acls"][0]["default"])

    def test_declarations_carry_their_scope_into_the_expectations(self):
        expected = self.gather(aws_with())["expected"]
        self.assertEqual(expected["zones"], [{"id": "zone-hcp-slot", "zone": "hcp-slot",
                                              "select": "subnet-tag", "tag": "seaplane.io/hcp-slot",
                                              "instances": 2, "members": 2, "region": None}])
        self.assertEqual(expected["flows"][0]["enforced_by"], "network-acl")
        self.assertEqual(expected["flows"][0]["from"], "hcp-slot")
        self.assertEqual(expected["provenance"], PROVENANCE)

    def test_an_account_with_no_tagged_subnets_reports_an_empty_inventory(self):
        aws = aws_with(subnets=[SUBNETS[3]], acls=[ACLS[2]])
        evidence = self.gather(aws)
        self.assertEqual(evidence["regions"], [{"region": REGION, "zones": []}])
        self.assertEqual(evidence["expected"]["zones"][0]["instances"], 2)

    def test_a_declaration_scoped_to_another_region_selects_no_subnets(self):
        elsewhere = {**ZONE, "region": "us-west-2"}
        evidence = self.gather(aws_with(), entries=(elsewhere, FLOW))
        self.assertEqual(evidence["regions"], [{"region": REGION, "zones": []}])
        self.assertEqual(evidence["expected"]["zones"][0]["region"], "us-west-2")

    def test_a_member_without_an_access_control_list_raises(self):
        orphaned = [acl("acl-02", ["subnet-c"], SLOT_RULES), ACLS[2]]
        with self.assertRaisesRegex(CollectionError, "no network ACL association"):
            self.gather(aws_with(acls=orphaned))

    def test_conflicting_access_control_list_associations_raise(self):
        duplicated = [*ACLS, acl("acl-03", ["subnet-a"], SLOT_RULES)]
        with self.assertRaisesRegex(CollectionError, "more than one network ACL"):
            self.gather(aws_with(acls=duplicated))

    def test_an_unsupported_zone_selector_raises(self):
        with self.assertRaisesRegex(CollectionError, "unsupported zone selector"):
            self.gather(aws_with(), entries=({**ZONE, "select": "vpc-tag"},))

    def test_a_failed_service_read_propagates(self):
        def boom(*_args):
            raise AwsError("AccessDenied")

        aws = FakeAws({("ec2", "describe-subnets", REGION): boom})
        with self.assertRaisesRegex(AwsError, "AccessDenied"):
            self.gather(aws)

    def test_a_declared_range_zone_is_carried_without_being_discovered(self):
        evidence = self.gather(aws_with(), entries=(ZONE, CIDR_ZONE, FLOW))
        zones = evidence["regions"][0]["zones"]
        self.assertEqual({row["zone"] for row in zones}, {"hcp-slot"})
        carried = {row["zone"]: row for row in evidence["expected"]["zones"]}
        self.assertEqual(carried["regional"], {"id": "zone-regional", "zone": "regional",
                                               "select": "cidr", "cidrs": ["10.9.0.0/16"],
                                               "region": None})
        self.assertNotIn("tag", carried["regional"])
