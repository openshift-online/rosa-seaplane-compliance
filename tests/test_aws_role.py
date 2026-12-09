import contextlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tool"))

import aws_role as r  # noqa: E402

# Fake IDs are built at run time so that no 12-digit number is ever committed
# (tests/test_no_account_ids.py enforces that for the whole repo).
FAKE_ID = "1" * 12
OTHER_FAKE_ID = "2" * 12

GOOD = """role-name: x
trust: same-account
managed-policies:
  - arn: arn:aws:iam::aws:policy/SecurityAudit
    needed-by: [a check]
actions:
  - action: iam:GetCredentialReport
    needed-by: a check
"""


def load(text):
    with tempfile.TemporaryDirectory() as t:
        p = Path(t) / "d.yaml"
        p.write_text(text)
        return r.load_definition(p)


class Definition(unittest.TestCase):
    def test_shipped_definition_is_valid(self):
        d = r.load_definition()
        self.assertEqual(d["trust"], "same-account")
        self.assertTrue(all(a["needed-by"] for a in d["actions"]))

    def test_shipped_definition_has_no_account_ids(self):
        text = r.DEFINITION.read_text()
        self.assertIsNone(r.ID_RE.search(text))

    def test_good_example_loads(self):
        self.assertEqual(load(GOOD)["role-name"], "x")

    def test_account_ids_are_rejected(self):
        for bad in (GOOD + f"# arn:aws:iam::{FAKE_ID}:role/x\n", GOOD.replace("x\ntrust", f"x{FAKE_ID}\ntrust")):
            with self.assertRaises(r.DefinitionError):
                load(bad)

    def test_account_scoped_arn_is_rejected(self):
        with self.assertRaises(r.DefinitionError):
            load(GOOD.replace("arn:aws:iam::aws:policy/SecurityAudit", "arn:aws:iam::acct:policy/Mine"))

    def test_write_actions_are_rejected(self):
        for act in ("iam:CreateUser", "s3:PutObject", "ec2:TerminateInstances", "iam:*", "sts:AssumeRole"):
            with self.assertRaises(r.DefinitionError, msg=act):
                load(GOOD.replace("iam:GetCredentialReport", act))

    def test_log_query_actions_cannot_be_granted_without_resource_scope(self):
        for action in ("logs:StartQuery", "logs:GetQueryResults", "logs:Get*", "logs:gEtQueryResults"):
            with self.subTest(action=action), self.assertRaisesRegex(r.DefinitionError, "configured log groups"):
                load(GOOD.replace("iam:GetCredentialReport", action))

    def test_execution_get_item_requires_table_scope(self):
        for action in ("dynamodb:GetItem", "dynamodb:Get*"):
            with self.subTest(action=action), self.assertRaisesRegex(r.DefinitionError, "configured execution tables"):
                load(GOOD.replace("iam:GetCredentialReport", action))

    def test_scoped_query_actions_are_limited_to_the_two_read_operations(self):
        for action in ("logs:StopQuery", "logs:PutLogEvents", "logs:*"):
            with self.subTest(action=action), self.assertRaisesRegex(r.DefinitionError, "supported query action"):
                load(GOOD + f"log-query-actions:\n  - action: {action}\n    needed-by: a check\n")

    def test_every_permission_must_say_why(self):
        with self.assertRaises(r.DefinitionError):
            load(GOOD.replace("    needed-by: a check\n", ""))
        with self.assertRaises(r.DefinitionError):
            load(GOOD.replace("    needed-by: [a check]\n", ""))

    def test_tags_must_use_characters_iam_accepts(self):
        for bad in ("a (b)", "a;b", "a,b"):
            with self.assertRaises(r.DefinitionError, msg=bad):
                load(GOOD + f"tags:\n  managed-by: \"{bad}\"\n")
        load(GOOD + "tags:\n  managed-by: ok-value_1.2:x/y=z+w@q\n")

    def test_only_same_account_trust_is_supported(self):
        with self.assertRaises(r.DefinitionError):
            load(GOOD.replace("same-account", "anyone"))


class Policies(unittest.TestCase):
    def test_trust_policy_names_only_the_account_root(self):
        p = r.trust_policy(OTHER_FAKE_ID)
        self.assertEqual(p["Statement"][0]["Principal"], {"AWS": f"arn:aws:iam::{OTHER_FAKE_ID}:root"})
        self.assertEqual(p["Statement"][0]["Action"], "sts:AssumeRole")

    def test_inline_policy_is_the_declared_actions_only(self):
        d = r.load_definition()
        stmt = r.inline_policy(d)["Statement"][0]
        self.assertEqual(stmt["Effect"], "Allow")
        self.assertEqual(stmt["Action"], sorted(a["action"] for a in d["actions"]))

    def test_log_query_statement_lists_exact_group_arns_in_the_target_account(self):
        definition = r.load_definition()
        groups = {"us-east-1": ["/aws/eks/regional/cluster"], "us-west-2": ["/api/access"]}
        wildcard, scoped = r.inline_policy(definition, FAKE_ID, groups)["Statement"]
        self.assertEqual(wildcard["Resource"], "*")
        self.assertTrue(set(wildcard["Action"]).isdisjoint(r.LOG_QUERY_ACTIONS))
        self.assertEqual(set(scoped["Action"]), r.LOG_QUERY_ACTIONS)
        first = f"arn:aws:logs:us-east-1:{FAKE_ID}:log-group:/aws/eks/regional/cluster"
        second = f"arn:aws:logs:us-west-2:{FAKE_ID}:log-group:/api/access"
        self.assertEqual(scoped["Resource"], [first, f"{first}:*", second, f"{second}:*"])

    def test_accounts_without_query_groups_do_not_receive_query_policy(self):
        policy = r.inline_policy(r.load_definition(), FAKE_ID, {})
        self.assertEqual([stmt["Sid"] for stmt in policy["Statement"]], ["ExplicitReadOnly"])

    def test_archive_role_grant_uses_one_exact_arn(self):
        definition = r.load_definition()
        arn = f"arn:aws:iam::{OTHER_FAKE_ID}:role/archive-reader"
        generic, archive = r.inline_policy(definition, archive_role_arn=arn)["Statement"]
        self.assertNotIn("sts:AssumeRole", generic["Action"])
        self.assertEqual(archive["Action"], "sts:AssumeRole")
        self.assertEqual(archive["Resource"], arn)
        with self.assertRaises(r.DefinitionError):
            r.inline_policy(definition, archive_role_arn=f"{arn}*")

    def test_zoa_read_grants_get_item_and_service_decrypt_only_for_the_configured_table(self):
        definition = r.load_definition()
        table = "region-zoa-executions"
        key = f"arn:aws:kms:us-east-1:{FAKE_ID}:key/fixture-key"
        generic, read, decrypt = r.inline_policy(
            definition, FAKE_ID, execution_tables={"us-east-1": table}, execution_keys={"us-east-1": key})["Statement"]
        self.assertNotIn("dynamodb:GetItem", generic["Action"])
        self.assertNotIn("kms:Decrypt", generic["Action"])
        self.assertEqual(read["Action"], "dynamodb:GetItem")
        self.assertEqual(read["Resource"], [f"arn:aws:dynamodb:us-east-1:{FAKE_ID}:table/{table}"])
        self.assertEqual(read["Condition"]["StringEquals"], {"dynamodb:Select": "SPECIFIC_ATTRIBUTES"})
        attributes = read["Condition"]["ForAllValues:StringEquals"]["dynamodb:Attributes"]
        self.assertIn("executionId", attributes)
        self.assertNotIn("params", attributes)
        self.assertEqual((decrypt["Action"], decrypt["Resource"]), ("kms:Decrypt", key))
        self.assertEqual(decrypt["Condition"]["StringEquals"], {
            "kms:ViaService": "dynamodb.us-east-1.amazonaws.com",
            "kms:EncryptionContext:aws:dynamodb:tableName": table,
            "kms:EncryptionContext:aws:dynamodb:subscriberId": FAKE_ID,
        })

    def test_zoa_key_comes_from_the_actual_table_in_the_target_account(self):
        tables = {"us-east-1": "region-zoa-executions"}
        description = {"SSEDescription": {"KMSMasterKeyArn": f"arn:aws:kms:us-east-1:{FAKE_ID}:key/fixture-key"}}
        with mock.patch.object(r.dynamodb, "describe_table", return_value=description):
            self.assertEqual(r.zoa_execution_keys(mock.Mock(), FAKE_ID, tables),
                             {"us-east-1": description["SSEDescription"]["KMSMasterKeyArn"]})
            with self.assertRaises(r.DefinitionError):
                r.zoa_execution_keys(mock.Mock(), OTHER_FAKE_ID, tables)

    def test_mask_hides_ids(self):
        self.assertEqual(r.mask(f"arn:aws:iam::{FAKE_ID}:role/x"), "arn:aws:iam::<ID>:role/x")


class Safety(unittest.TestCase):
    def test_execution_scope_is_planned_only_for_the_configured_account(self):
        plans = {}
        with mock.patch.object(sys, "argv", ["x", "plan", "--env", "integration"]), \
                mock.patch.object(r.aws_access, "audit_archive", return_value=None), \
                mock.patch.object(r.aws_access, "aws_environment", return_value=contextlib.nullcontext()), \
                mock.patch.object(r, "cmd_plan", side_effect=lambda args, definition: plans.update(
                    {args.ro_profile: args.execution_tables})):
            r.main()
        self.assertEqual(plans, {"rsc-central-ro": {}, "rsc-regional-ro": {"us-east-1": "regional-zoa-executions"},
                                 "rsc-management-mc01-ro": {}})

    def test_archive_access_is_planned_only_for_central(self):
        archive = {"role_arn": f"arn:aws:iam::{OTHER_FAKE_ID}:role/archive-reader"}
        plans = {}
        with mock.patch.object(sys, "argv", ["x", "plan", "--env", "integration"]), \
                mock.patch.object(r.aws_access, "audit_archive", return_value=archive), \
                mock.patch.object(r.aws_access, "aws_environment", return_value=contextlib.nullcontext()), \
                mock.patch.object(r, "cmd_plan", side_effect=lambda args, definition: plans.update(
                    {args.ro_profile: args.archive})):
            r.main()
        self.assertEqual(plans, {"rsc-central-ro": archive, "rsc-regional-ro": None,
                                 "rsc-management-mc01-ro": None})

    def test_writes_need_an_explicit_yes(self):
        import argparse
        for fn in (r.cmd_apply, r.cmd_delete):
            with self.assertRaises(SystemExit):
                fn(argparse.Namespace(profile="p", yes=False), r.load_definition())

    def test_main_refuses_to_write_without_yes_before_touching_aws(self):
        from unittest import mock
        for cmd in ("apply", "delete"):
            with mock.patch.object(sys, "argv", ["x", cmd, "--env", "integration"]):
                with mock.patch.object(r.aws_access, "aws_environment", side_effect=AssertionError("touched AWS")):
                    with self.assertRaises(SystemExit) as cm:
                        r.main()
                    self.assertIn("--yes", str(cm.exception))

    def test_unknown_account_is_rejected_before_touching_aws(self):
        from unittest import mock
        with mock.patch.object(sys, "argv", ["x", "plan", "--env", "integration", "--account", "nope"]):
            with mock.patch.object(r.aws_access, "aws_environment", side_effect=AssertionError("touched AWS")):
                with self.assertRaises(SystemExit) as cm:
                    r.main()
                self.assertIn("unknown account", str(cm.exception))


class LogQueryVerification(unittest.TestCase):
    def setUp(self):
        self.args = SimpleNamespace(profile="admin", ro_profile="reader",
                                    log_query_groups={"us-east-1": ["/approved/first", "/approved/second"]})
        self.role_arn = f"arn:aws:iam::{FAKE_ID}:role/query"
        self.outside = r.log_group_arns(FAKE_ID, "us-east-1", "rsc-unlisted-query-probe")

    def simulation(self, decision):
        return json.dumps({"EvaluationResults": [
            {"EvalActionName": action, "EvalResourceName": resource, "EvalDecision": decision}
            for action in r.LOG_QUERY_ACTIONS for resource in self.outside]})

    def test_verifies_the_outside_group_and_queries_every_approved_group(self):
        with mock.patch.object(r, "aws", return_value=self.simulation("implicitDeny")) as simulate, \
                mock.patch.object(r.logs_insights, "query") as query:
            r.verify_log_queries(self.args, FAKE_ID, self.role_arn)
        self.assertEqual(simulate.call_args.args[-2:], tuple(self.outside))
        self.assertEqual([call.kwargs["log_group"] for call in query.call_args_list], self.args.log_query_groups["us-east-1"])
        for call in query.call_args_list:
            self.assertEqual(call.args[0].profile, "reader")
            self.assertEqual(call.kwargs["expression"], "stats count(*) as events")
            self.assertTrue(call.kwargs["aggregate"])

    def test_refuses_a_role_that_can_query_outside_the_scope(self):
        with mock.patch.object(r, "aws", return_value=self.simulation("allowed")), \
                mock.patch.object(r.logs_insights, "query") as query:
            with self.assertRaisesRegex(r.DefinitionError, "outside the allowed log groups"):
                r.verify_log_queries(self.args, FAKE_ID, self.role_arn)
        query.assert_not_called()

    def test_verifies_resource_specific_results_for_multiple_arns(self):
        results = [{"EvalActionName": action, "EvalDecision": "implicitDeny",
                    "ResourceSpecificResults": [
                        {"EvalResourceName": resource, "EvalResourceDecision": "implicitDeny"}
                        for resource in self.outside]}
                   for action in sorted(r.LOG_QUERY_ACTIONS)]
        with mock.patch.object(r, "aws", return_value=json.dumps({"EvaluationResults": results})), \
                mock.patch.object(r.logs_insights, "query") as query:
            r.verify_log_queries(self.args, FAKE_ID, self.role_arn)
            self.assertEqual(query.call_count, 2)
            query.reset_mock()
            # The action-level decision is still implicitDeny in a mixed response.
            results[0]["ResourceSpecificResults"][1]["EvalResourceDecision"] = "allowed"
            r.aws.return_value = json.dumps({"EvaluationResults": results})
            with self.assertRaisesRegex(r.DefinitionError, "outside the allowed log groups"):
                r.verify_log_queries(self.args, FAKE_ID, self.role_arn)
            query.assert_not_called()


if __name__ == "__main__":
    unittest.main()
