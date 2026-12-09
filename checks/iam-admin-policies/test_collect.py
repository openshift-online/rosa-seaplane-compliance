import json
import os
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

CHECK = Path(__file__).resolve().parent
ADMIN = {"Statement": {"Effect": "Allow", "Action": ["*"], "Resource": "*"}}
AWS_ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"
AWS_POWER = "arn:aws:iam::aws:policy/PowerUserAccess"
POWER = {"Statement": [
    {"Effect": "Allow", "NotAction": ["iam:*", "organizations:*", "account:*"], "Resource": "*"},
    {"Effect": "Allow", "Action": ["iam:ListRoles", "organizations:DescribeOrganization",
                                   "account:ListRegions"], "Resource": "*"},
]}


def policy_response():
    return {
        "Policies": [{
            "Arn": AWS_ADMIN,
            "PolicyVersionList": [
                {"IsDefaultVersion": False, "Document": {"Statement": "old"}},
                {"IsDefaultVersion": True, "Document": quote(json.dumps(ADMIN))},
            ],
        }],
        "UserDetailList": [{"UserName": "example-user", "UserPolicyList": [], "AttachedManagedPolicies": []}],
        "GroupDetailList": [{"GroupName": "example-group", "AttachedManagedPolicies": [],
                             "GroupPolicyList": [{"PolicyName": "inline-admin", "PolicyDocument": ADMIN}]}],
        "RoleDetailList": [
            {"RoleName": "example-role", "RoleId": "example-id", "RolePolicyList": [],
             "AttachedManagedPolicies": [{"PolicyName": "AdministratorAccess", "PolicyArn": AWS_ADMIN}]},
            {"RoleName": "service-linked", "Path": "/aws-service-role/example.amazonaws.com/",
             "RolePolicyList": [], "AttachedManagedPolicies": []},
        ],
    }


class FakeAws:
    def __init__(self, value, user_policies=()):
        self.value = value
        self.user_policies = dict(user_policies)
        self.calls = []

    def call(self, service, op, *args):
        self.calls.append(op)
        assert service == "iam"
        if op == "list-user-policies":
            assert args == ("--user-name", "example-user")
            return {"PolicyNames": list(self.user_policies)}
        if op == "get-user-policy":
            assert args[:3] == ("--user-name", "example-user", "--policy-name")
            policy = self.user_policies[args[3]]
            if isinstance(policy, Exception):
                raise policy
            return {"UserName": "example-user", "PolicyName": args[3], "PolicyDocument": policy}
        assert op == "get-account-authorization-details"
        assert args == ("--filter", "User", "Group", "Role", "LocalManagedPolicy", "AWSManagedPolicy")
        if isinstance(self.value, Exception):
            raise self.value
        return self.value


class AdminCollector(unittest.TestCase):
    def collect(self, value):
        collector = runpy.run_path(str(CHECK / "collect"))["collect"]
        aws = value if isinstance(value, FakeAws) else FakeAws(value)
        with patch.dict(collector.__globals__, {"Aws": lambda _: aws}):
            with patch.dict(os.environ, {"AWS_PROFILE": "rsc-example-ro", "RSC_CHECK": "iam-admin-policies"}):
                return collector("example")

    def test_reads_default_managed_policy_version_and_inline_group_grant(self):
        evidence = self.collect(policy_response())
        user, group, role = evidence["principals"]
        self.assertEqual(evidence["problems"], [])
        self.assertEqual(user["grants"], [])
        self.assertEqual(group["grants"], [{"name": "inline-admin", "type": "inline", "conditional": False}])
        self.assertEqual(role["grants"], [{"name": "AdministratorAccess", "type": "managed", "conditional": False}])
        self.assertNotIn("arn:", json.dumps(evidence))

    def test_retains_other_principals_when_a_managed_policy_is_unreadable(self):
        value = policy_response()
        value["Policies"] = []
        _, group, role = self.collect(value)["principals"]
        self.assertEqual(len(group["grants"]), 1)
        self.assertEqual(role["grants"], [])
        self.assertIn("could not be assessed", role["problems"][0])

    def test_truncated_or_denied_inventory_is_incomplete(self):
        for value in ({"NextToken": "next"}, OSError("unavailable")):
            with self.subTest(value=value):
                evidence = self.collect(value)
                self.assertEqual(evidence["principals"], [])
                self.assertEqual(evidence["problems"], ["IAM authorization inventory could not be read completely"])

    def test_missing_user_policies_are_listed_and_empty_is_complete(self):
        value = policy_response()
        del value["UserDetailList"][0]["UserPolicyList"]
        aws = FakeAws(value)
        user, *_ = self.collect(aws)["principals"]
        self.assertEqual(user["problems"], [])
        self.assertEqual(user["grants"], [])
        self.assertEqual(aws.calls, ["get-account-authorization-details", "list-user-policies"])

    def test_reads_listed_user_policies_and_keeps_other_documents_when_one_read_fails(self):
        value = policy_response()
        del value["UserDetailList"][0]["UserPolicyList"]
        aws = FakeAws(value, [("unreadable", OSError("denied")), ("inline-admin", ADMIN)])
        user, *_ = self.collect(aws)["principals"]
        self.assertEqual(user["problems"], ["inline policy unreadable could not be read"])
        self.assertEqual(user["grants"], [{"name": "inline-admin", "type": "inline", "conditional": False}])
        self.assertEqual(aws.calls, ["get-account-authorization-details", "list-user-policies",
                                     "get-user-policy", "get-user-policy"])

    def test_default_power_user_policy_is_broad_and_lacks_an_iam_admin_action(self):
        value = policy_response()
        value["Policies"].append({"Arn": AWS_POWER, "PolicyVersionList": [
            {"IsDefaultVersion": False, "Document": ADMIN},
            {"IsDefaultVersion": True, "Document": POWER},
        ]})
        role = value["RoleDetailList"][0]
        role["AttachedManagedPolicies"] = [{"PolicyName": "PowerUserAccess", "PolicyArn": AWS_POWER}]
        role["RolePolicyList"] = [{"PolicyName": "storage-guard", "PolicyDocument": {"Statement": {
            "Effect": "Deny", "Action": "s3:DeleteBucket", "Resource": "arn:aws:s3:::example-archive",
        }}}]
        *_, assessed = self.collect(value)["principals"]
        self.assertEqual(assessed["grants"], [])
        self.assertEqual(assessed["restricted_grants"], [{
            "name": "PowerUserAccess", "type": "managed", "conditional": False, "excluded_action": "iam:CreateUser",
        }])
        self.assertTrue(assessed["explicit_deny"])
        self.assertEqual(assessed["problems"], [])

    def test_allow_in_another_policy_can_restore_all_excluded_actions(self):
        value = policy_response()
        role = value["RoleDetailList"][0]
        role["AttachedManagedPolicies"] = []
        role["RolePolicyList"] = [
            {"PolicyName": "broad", "PolicyDocument": {"Statement": {
                "Effect": "Allow", "NotAction": "IAM:*", "Resource": "*",
            }}},
            {"PolicyName": "restored", "PolicyDocument": {"Statement": {
                "Effect": "Allow", "Action": "iam:*", "Resource": "*",
            }}},
        ]
        *_, assessed = self.collect(value)["principals"]
        self.assertEqual(assessed["grants"], [{"name": "broad", "type": "inline", "conditional": False}])
        self.assertEqual(assessed["restricted_grants"], [])
        self.assertEqual(assessed["problems"], [])

        role["RolePolicyList"][1]["PolicyDocument"]["Statement"]["Condition"] = {
            "Bool": {"aws:MultiFactorAuthPresent": "true"},
        }
        *_, assessed = self.collect(value)["principals"]
        self.assertEqual(assessed["grants"], [])
        self.assertEqual(assessed["restricted_grants"], [])
        self.assertEqual(assessed["problems"], ["inline policy broad has action exclusions requiring review"])

    def test_global_deny_of_an_admin_action_is_conclusive(self):
        value = policy_response()
        value["RoleDetailList"][0]["RolePolicyList"] = [{"PolicyName": "guard", "PolicyDocument": {"Statement": {
            "Effect": "Deny", "Action": "iam:CreateUser", "Resource": "*",
        }}}]
        *_, assessed = self.collect(value)["principals"]
        self.assertEqual(assessed["denied_admin_action"], "iam:CreateUser")
