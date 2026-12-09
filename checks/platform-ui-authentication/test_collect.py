import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.ui_authentication import argo_auth, grafana_auth, oidc_endpoints


ISSUER = "https://identity.example.invalid/realm"
EXPECTED = {"issuer": ISSUER, "clients": {"argocd": "argo-client", "grafana": "grafana-client"}}


def config(name, data):
    return {"kind": "ConfigMap", "metadata": {"name": name}, "data": data}


def deployment(name, **settings):
    return {"kind": "Deployment", "spec": {"template": {"spec": {"containers": [{"name": name, **settings}]}}}}


def argo(config_map, rbac, **server):
    return [config("argocd-cm", config_map), config("argocd-rbac-cm", rbac), deployment("server", **server)]


def grafana(config_ini, **settings):
    return [config("grafana", {"grafana.ini": config_ini}), deployment("grafana", **settings)]


class PlatformAuthentication(unittest.TestCase):
    def test_argocd_defaults_show_local_admin_and_missing_provider(self):
        observed = argo_auth(argo({}, {}), EXPECTED, None)
        self.assertEqual(observed, {"anonymous_disabled": True, "local_auth_disabled": False,
                                    "provider_approved": False, "group_roles_approved": False})

    def test_argocd_resolves_runtime_disable_auth_and_local_alias(self):
        docs = argo({"admin.enabled": "false", "accounts.example": "apiKey"}, {}, env=[{
            "name": "ARGOCD_SERVER_DISABLE_AUTH", "valueFrom": {"configMapKeyRef": {
                "name": "params", "key": "server.disable.auth", "optional": True}},
        }])
        docs.append(config("params", {"server.disable.auth": "true"}))
        observed = argo_auth(docs, EXPECTED, {})
        self.assertFalse(observed["anonymous_disabled"])
        self.assertFalse(observed["local_auth_disabled"])
        self.assertIsNone(argo_auth(docs, EXPECTED, None)["local_auth_disabled"])

    def test_argocd_oidc_matches_approved_policy_and_only_group_claim(self):
        docs = argo({"admin.enabled": "false", "oidc.config": f"issuer: {ISSUER}\nclientID: argo-client"},
                    {"policy.csv": "g, example-group, role:readonly", "scopes": "[groups]"})
        observed = argo_auth(docs, EXPECTED, {"role-mapping": "g,example-group,role:readonly"})
        self.assertTrue(all(observed.values()), observed)
        observed = argo_auth(docs, EXPECTED, None)
        self.assertIsNone(observed["group_roles_approved"])
        docs[1]["data"]["policy.extra.csv"] = "g, additional-entity, role:admin"
        self.assertFalse(argo_auth(docs, EXPECTED, {"role-mapping": "g,example-group,role:readonly"})["group_roles_approved"])

    def test_grafana_decides_provider_group_policy_and_env_overrides(self):
        auth, token, info = oidc_endpoints(ISSUER)
        mapping = "contains(groups[*], 'example-team') && 'Viewer'"
        ini = f"""[auth]
disable_login_form = true
[auth.basic]
enabled = false
[auth.anonymous]
enabled = false
[auth.generic_oauth]
enabled = true
client_id = grafana-client
auth_url = {auth}
token_url = {token}
api_url = {info}
allowed_groups = example-team
groups_attribute_path = groups
role_attribute_path = {mapping}
role_attribute_strict = true
"""
        baseline = {"groups": ["example-team"], "role-mapping": mapping}
        self.assertTrue(all(grafana_auth(grafana(ini), EXPECTED, baseline).values()))
        docs = grafana(ini, envFrom=[{"configMapRef": {"name": "env"}}])
        docs.append(config("env", {"GF_AUTH_BASIC_ENABLED": "true"}))
        self.assertFalse(grafana_auth(docs, EXPECTED, baseline)["local_auth_disabled"])
        self.assertIsNone(grafana_auth(docs, EXPECTED, None)["group_roles_approved"])

    def test_grafana_basic_defaults_enabled_even_when_login_form_disabled(self):
        observed = grafana_auth(grafana("[auth]\ndisable_login_form = true\n"), EXPECTED, None)
        self.assertFalse(observed["local_auth_disabled"])
        self.assertFalse(observed["provider_approved"])
