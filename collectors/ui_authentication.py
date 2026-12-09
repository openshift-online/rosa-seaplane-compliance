"""Read authentication settings from the platform's rendered UI manifests."""

import configparser
import csv
import json
import re
import subprocess
from urllib.parse import urlsplit

import yaml

from collectors.runtime import CollectionError

UI_CLIENTS = ("argocd", "grafana", "prometheus", "thanos")
CHARTS = {
    "argocd": ("argo-cd", "shared/argocd", "server"),
    "grafana": ("grafana", "regional-cluster/grafana", "grafana"),
}
INPUT_FILE = "pipeline-regional-cluster-inputs/terraform.json"


def issuer_url(value):
    if not isinstance(value, str):
        return None
    url = urlsplit(value)
    if (url.scheme != "https" or not url.netloc or url.username or url.password
            or url.query or url.fragment or any(char.isspace() for char in value)):
        return None
    return value.rstrip("/")


def oidc_endpoints(issuer):
    base = f"{issuer}/protocol/openid-connect"
    return (f"{base}/auth", f"{base}/token", f"{base}/userinfo")


def ui_inputs(document):
    """The pipeline's environment-specific issuer and client configuration."""
    enabled = document.get("enable_sre_tools_gateway")
    if type(enabled) is not bool:
        raise CollectionError("missing intended UI gateway setting")
    return {
        "enabled": enabled,
        "regional_id": document.get("regional_id"),
        "deployment_name": document.get("deployment_name"),
        "domain": document.get("environment_domain"),
        "issuer": issuer_url(document.get("sre_oidc_issuer_url")),
        "clients": {name: document.get(f"sre_{name}_oidc_client_id") or None for name in UI_CLIENTS},
    }


def render_ui(source, values, cluster, name):
    release, relative, _ = CHARTS[name]
    chart = source / "argocd/config" / relative
    if not values.is_file():
        raise CollectionError("cannot read pinned UI environment values")
    command = ["helm", "template", release, str(chart)]
    cluster_values = chart / f"values-{cluster}.yaml"
    if cluster_values.is_file():
        command.extend(["--values", str(cluster_values)])
    command.extend(["--values", str(values)])
    try:
        result = subprocess.run(command, cwd=source, capture_output=True, text=True, timeout=60, check=False)
    except (OSError, subprocess.SubprocessError):
        raise CollectionError("cannot run the Helm UI render") from None
    if result.returncode:
        raise CollectionError("Helm could not render the pinned UI chart")
    return [document for document in yaml.safe_load_all(result.stdout) if isinstance(document, dict)]


def named_config(maps, name):
    if name not in maps:
        raise CollectionError(f"missing rendered configuration {name}")
    return maps[name]


def render_parts(documents, name):
    _, _, container_name = CHARTS[name]
    maps = {document["metadata"]["name"]: document.get("data", {}) for document in documents
            if document.get("kind") == "ConfigMap"}
    containers = [container for document in documents if document.get("kind") in {"Deployment", "StatefulSet"}
                  for container in document["spec"]["template"]["spec"]["containers"]
                  if container["name"] == container_name]
    if len(containers) != 1:
        raise CollectionError("cannot identify the rendered UI server container")
    return maps, containers[0]


def boolean(value):
    if type(value) is bool:
        return value
    if isinstance(value, str) and value.lower() in {"true", "false"}:
        return value.lower() == "true"
    raise CollectionError("a rendered UI authentication flag is invalid")


def state_flag(settings, key, default):
    return boolean(settings[key]) if key in settings else default


def provider_matches(issuer, client, expected, name):
    if not issuer or not client:
        return False
    if not expected["issuer"] or not expected["clients"][name]:
        return None
    return issuer == expected["issuer"] and client == expected["clients"][name]


def argo_disable_auth(maps, server):
    flag = "--disable-auth"
    for arg in server.get("args", []):
        if arg == flag:
            return True
        if arg.startswith(f"{flag}="):
            return boolean(arg.split("=", 1)[1])
    if server.get("envFrom"):
        return None
    for entry in server.get("env", []):
        if entry.get("name") == "ARGOCD_SERVER_DISABLE_AUTH":
            if "value" in entry:
                return boolean(entry["value"])
            reference = (entry.get("valueFrom") or {}).get("configMapKeyRef")
            if not reference:
                return None
            settings = named_config(maps, reference["name"])
            if reference["key"] in settings or reference.get("optional") is True:
                return state_flag(settings, reference["key"], False)
            return None
    return False


def policy_rows(rbac):
    return sorted(tuple(value.strip() for value in row)
                  for key, value in rbac.items() if key == "policy.csv" or key.startswith("policy.")
                  and key.endswith(".csv")
                  for row in csv.reader(value.splitlines()) if row and row[0].strip()
                  and not row[0].lstrip().startswith("#"))


def argo_group_mapping(rbac, approved):
    rows = policy_rows(rbac)
    scopes = yaml.safe_load(rbac.get("scopes", "[groups]"))
    if not isinstance(scopes, list) or set(scopes) != {"groups"}:
        return False
    if not any(len(row) == 3 and row[0] == "g" for row in rows):
        return False
    if rbac.get("policy.default", "").strip():
        return False
    if not approved:
        return None
    # A reviewed copy of the complete policy distinguishes group grants from direct subject grants.
    return rows == policy_rows({"policy.csv": approved["role-mapping"]})


def argo_auth(documents, expected, approved):
    maps, server = render_parts(documents, "argocd")
    cm = named_config(maps, "argocd-cm")
    rbac = named_config(maps, "argocd-rbac-cm")
    local_accounts = {key.removeprefix("accounts.") for key, value in cm.items() if key.startswith("accounts.")
                      and not key.endswith(".enabled") and value.strip()
                      and state_flag(cm, f"{key}.enabled", True)}
    approved_local = set((approved or {}).get("local-accounts", []))
    disable_auth = argo_disable_auth(maps, server)
    anonymous = state_flag(cm, "users.anonymous.enabled", False)
    direct = yaml.safe_load(cm.get("oidc.config") or "{}")
    dex = yaml.safe_load(cm.get("dex.config") or "{}")
    if not isinstance(direct, dict) or not isinstance(dex, dict):
        raise CollectionError("cannot read rendered federated login configuration")
    provider = None if dex.get("connectors") or "$" in str(direct.get("issuer", "")) else provider_matches(
        issuer_url(direct.get("issuer")), direct.get("clientID"), expected, "argocd")
    local_disabled = not state_flag(cm, "admin.enabled", True) and local_accounts <= approved_local
    if local_accounts and approved is None and not state_flag(cm, "admin.enabled", True):
        local_disabled = None
    return {
        "anonymous_disabled": False if anonymous or disable_auth is True else (True if disable_auth is False else None),
        "local_auth_disabled": local_disabled,
        "provider_approved": provider,
        "group_roles_approved": argo_group_mapping(rbac, approved),
    }


def grafana_environment(container, maps):
    values = {}
    for source in container.get("envFrom", []):
        reference = source.get("configMapRef")
        if reference is None or reference.get("name") not in maps:
            raise CollectionError("cannot resolve a rendered Grafana environment source")
        values.update({source.get("prefix", "") + key: value
                       for key, value in maps[reference["name"]].items()})
    for entry in container.get("env", []):
        values[entry["name"]] = entry.get("value")
    return values


def grafana_ini(maps, container):
    config = named_config(maps, "grafana").get("grafana.ini")
    if not isinstance(config, str):
        raise CollectionError("missing rendered Grafana authentication configuration")
    ini = configparser.ConfigParser(interpolation=None)
    ini.read_string(config)
    env = grafana_environment(container, maps)
    if env.get("GF_PATHS_CONFIG") or any(arg.startswith(("--config", "cfg:")) for arg in container.get("args", [])):
        raise CollectionError("rendered Grafana uses a different configuration source")
    return ini, env


def grafana_setting(ini, env, section, key, default):
    env_key = "_".join(("GF", section, key)).replace(".", "_").upper()
    value = env.get(env_key, ini.get(section, key, fallback=default))
    if value is None or isinstance(value, str) and ("${" in value or "$__" in value):
        raise CollectionError("cannot resolve a rendered Grafana authentication setting")
    return value


def grafana_auth(documents, expected, approved):
    maps, container = render_parts(documents, "grafana")
    ini, env = grafana_ini(maps, container)

    def setting(section, key, default=""):
        return grafana_setting(ini, env, section, key, default)

    def flag(section, key="enabled", default=False):
        return boolean(setting(section, key, default))

    generic = "auth.generic_oauth"
    oauth = flag(generic)
    extra_sections = {"auth.proxy", "auth.ldap", "auth.jwt", "auth.saml", "auth.azuread", "auth.github",
                      "auth.gitlab", "auth.google", "auth.grafana_com", "auth.okta"}
    extra_sections |= {section for section in ini.sections() if section.startswith("auth.")}
    alternate = any(flag(section) for section in extra_sections - {generic, "auth.anonymous", "auth.basic"})
    provider = False
    if oauth and not alternate:
        client = setting(generic, "client_id")
        if not expected["issuer"] or not expected["clients"]["grafana"]:
            provider = None
        else:
            endpoints = tuple(setting(generic, key) for key in ("auth_url", "token_url", "api_url"))
            provider = endpoints == oidc_endpoints(expected["issuer"]) and client == expected["clients"]["grafana"]
    groups = set(re.split(r"[,\s]+", setting(generic, "allowed_groups").strip())) - {""}
    mapping = setting(generic, "role_attribute_path").strip()
    mapping_configured = (oauth and bool(groups) and bool(mapping) and flag(generic, "role_attribute_strict")
                          and not flag(generic, "skip_org_role_sync") and not setting(generic, "org_mapping")
                          and setting(generic, "groups_attribute_path") == "groups")
    roles = False
    if mapping_configured:
        roles = None if not approved else groups == set(approved["groups"]) and mapping == approved["role-mapping"].strip()
    return {
        "anonymous_disabled": not flag("auth.anonymous"),
        "local_auth_disabled": not flag("auth.basic", default=True),
        "provider_approved": provider,
        "group_roles_approved": roles,
    }


def collect_rendered(source, environment, regions, cluster, approvals):
    applications, problems = [], []
    for region in regions:
        folder = source / "deploy" / environment / region
        values = folder / f"argocd-values-{cluster}.yaml"
        try:
            expected = ui_inputs(json.loads((folder / INPUT_FILE).read_text()))
        except (OSError, ValueError, AttributeError, CollectionError):
            expected = {"issuer": None, "clients": dict.fromkeys(UI_CLIENTS)}
        for app in (("argocd", "grafana") if cluster == "regional-cluster" else ("argocd",)):
            try:
                rendered = render_ui(source, values, cluster, app)
                read_auth = argo_auth if app == "argocd" else grafana_auth
                controls = read_auth(rendered, expected, approvals.get((region, app)))
                applications.append({"name": app, "region": region, **controls})
            except (CollectionError, yaml.YAMLError, configparser.Error, TypeError, KeyError, ValueError, AttributeError):
                problems.append(f"could not evaluate rendered {app} authentication in {region}")
    return applications, problems
