"""Read intended infrastructure settings using local, non-deploying renderers."""
import json
import re
import subprocess
from contextlib import ExitStack
from pathlib import Path
from urllib.parse import quote

import yaml

from collectors.github.commits import GhError, SHA_RE
from collectors.github.source_tree import checkout
from collectors.runtime import CollectionError

VENDORED = {"vendor", ".terraform", "node_modules"}
CLUSTER_TYPES = ("regional-cluster", "management-cluster")
YAML_ERRORS = (ValueError, TypeError, KeyError, OSError, yaml.YAMLError)
CONTAINER_FIELDS = ("containers", "initContainers", "ephemeralContainers")
POD_TEMPLATE_KINDS = {"Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job",
                      "ReplicationController", "Rollout"}
TLS_URL = re.compile(r"http://[a-z0-9][a-z0-9.-]*\.svc(?:\.cluster\.local)?(?=[:/\s\"']|$)", re.I)
DB_URL = re.compile(r"postgres(?:ql)?://", re.I)
DB_MODE = re.compile(r"\bsslmode=([a-z-]+)", re.I)
HASH = re.compile(r"(?:zh:[0-9a-f]{64}|h1:[A-Za-z0-9+/]{43}=)")
INFRA_ROOT = '$' '{dirname(find_in_parent_folders("root.hcl"))}'


class ManifestLoader(getattr(yaml, "CSafeLoader", yaml.SafeLoader)):
    """Accept the YAML equals scalar emitted in rendered metric relabeling rules."""


ManifestLoader.add_constructor("tag:yaml.org,2002:value", ManifestLoader.construct_scalar)


def source_file(name):
    path = Path(name)
    return (path.name in {"Chart.yaml", "Chart.lock", "terragrunt.hcl", ".terraform.lock.hcl", "kustomization.yaml"}
            or name.endswith((".tf", ".tf.json", ".tfvars", ".tfvars.json"))
            or path.suffix in {".yaml", ".yml", ".json", ".hcl"} and path.parts
            and path.parts[0] in {"argocd", "config", "deploy", "manifests", "infra"})


def is_source(path, root):
    if not path.is_file() or VENDORED.intersection(path.relative_to(root).parts):
        return False
    return not any(parent.name == "charts" and (parent.parent / "Chart.yaml").is_file()
                   for parent in path.parents if parent.is_relative_to(root))


def execute(*command):
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=90, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        raise CollectionError(f"{Path(command[0]).name} could not run") from error
    if result.returncode:
        raise CollectionError(f"{Path(command[0]).name} exited with code {result.returncode}")
    return result.stdout


def read_yaml(path):
    with path.open() as stream:
        return yaml.safe_load(stream)


def parse_hcl(paths):
    """Conftest's parser reads source as data without Terraform initialization."""
    data = {}
    for offset in range(0, len(paths), 100):
        subset = paths[offset:offset + 100]
        rows = json.loads(execute("conftest", "parse", "--combine", "--parser", "hcl2",
                                  *[str(p) for p in subset]))
        for row in rows:
            data[Path(row["path"])] = row["contents"]
        if not set(subset) <= data.keys():
            raise CollectionError("HCL parser did not return every requested file")
    return data


def block_items(document, name):
    blocks = document.get(name) or []
    return blocks if isinstance(blocks, list) else [blocks]


def local_module_paths(doc, directory):
    for module_label in block_items(doc, "module"):
        for module_blocks in module_label.values():
            for block in module_blocks if isinstance(module_blocks, list) else [module_blocks]:
                source = block.get("source", "")
                if isinstance(source, str) and source.startswith(("./", "../")):
                    yield (directory / source).resolve()


def provider_requirements(documents):
    providers, local_names = set(), set()
    for doc in documents:
        for terraform in block_items(doc, "terraform"):
            for providers_block in block_items(terraform, "required_providers"):
                for name, config in providers_block.items():
                    if name != "terraform":
                        declared = config.get("source") if isinstance(config, dict) else None
                        providers.add(provider_address(declared or "hashicorp/" + name))
                        local_names.add(name)
        for kind in ("resource", "data"):
            for declarations in block_items(doc, kind):
                local_names.update(resource.split("_", 1)[0] for resource in declarations if "_" in resource)
    for name in local_names - {"terraform"}:
        if not any(provider.rsplit("/", 1)[-1] == name for provider in providers):
            providers.add(provider_address("hashicorp/" + name))
    return providers


def provider_address(source):
    address = f"registry.terraform.io/{source}" if source.count("/") == 1 else source
    return address.lower()


def provider_rows(root, sources, locks, wrappers=None):
    modules = {}
    for path, doc in sources.items():
        modules.setdefault(path.parent.resolve(), []).append(doc)
    called = {path for directory, docs in modules.items() for doc in docs
              for path in local_module_paths(doc, directory)}

    def dependencies(directory, visited):
        if directory in visited:
            return
        visited.add(directory)
        for doc in modules.get(directory, []):
            yield doc
            for child in local_module_paths(doc, directory):
                yield from dependencies(child, visited)

    rows = []
    standalone = {path for path in modules.keys() - called if "modules" not in path.relative_to(root).parts}
    roots = {path: path for path in standalone | {file.parent.resolve() for file in locks}}
    roots.update(wrappers or {})
    for directory, module in sorted(roots.items()):
        available = (locks.get(directory / ".terraform.lock.hcl") or {}).get("provider", {})
        for provider in sorted(provider_requirements(dependencies(module, set())) | available.keys()):
            lock = (available.get(provider) or [{}])[0]
            hashes = lock.get("hashes") or []
            rows.append({"root": str(directory.relative_to(root)), "provider": provider,
                         "version_pinned": bool(re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.-]+)?",
                                                            str(lock.get("version", "")))),
                         "hashes_verified": bool(hashes) and all(isinstance(value, str) and HASH.fullmatch(value)
                                                                 for value in hashes)})
    return rows


def terragrunt_roots(root, environment_snapshot):
    """Resolve the selected account roots through their checked-in common inputs."""
    infra = root / "infra"
    environments = infra / "environments"
    if not (infra / "root.hcl").is_file() or not environments.is_dir():
        return {}, []
    selected = environments / environment_snapshot
    if not selected.is_dir():
        return {}, ["could not read the environment's account infrastructure inputs"]
    inputs = sorted(path for scope in (selected, environments / "shared") for path in scope.rglob("terragrunt.hcl"))
    if not inputs:
        return {}, ["no account infrastructure roots were declared"]
    common = sorted((infra / "_envcommon").glob("*.hcl"))
    definitions = parse_hcl([*inputs, *common])
    roots, problems = {}, []
    for path in inputs:
        try:
            config = definitions[path]
            terraform = block_items(config, "terraform")
            if not terraform:
                include = config["include"]["envcommon"][0]["path"]
                if not include.startswith(INFRA_ROOT + "/_envcommon/"):
                    raise ValueError("unsupported common-input reference")
                file = local_reference(root, infra, include.removeprefix(INFRA_ROOT + "/"))
                terraform = block_items(definitions[file], "terraform")
            source = terraform[0]["source"]
            if not source.startswith(INFRA_ROOT + "//modules/"):
                raise ValueError("unsupported module reference")
            module = local_reference(root, infra, source.removeprefix(INFRA_ROOT + "//"))
            if not module.is_dir():
                raise ValueError("invalid module reference")
            roots[path.parent] = module
        except (ValueError, KeyError, TypeError, IndexError, AttributeError, CollectionError):
            problems.append(f"could not resolve account infrastructure inputs for {path.parent.relative_to(root)}")
    return roots, problems


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for member in value.values():
            yield from strings(member)
    elif isinstance(value, list):
        for member in value:
            yield from strings(member)


def transport_rows(subject, document):
    modes, plaintext = set(), False
    for value in strings(document):
        plaintext |= bool(TLS_URL.search(value))
        if DB_URL.search(value):
            modes.update(DB_MODE.findall(value) or ["unspecified"])
    return {"subject": subject, "plaintext_service": plaintext, "database_tls_modes": sorted(modes)}


def identity(document):
    metadata = document.get("metadata") or {}
    return f"{document['kind']}/{metadata.get('namespace', 'default')}/{metadata.get('name', '')}"


def pod_spec(document):
    kind, spec = document["kind"], document.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        return spec.get("jobTemplate", {}).get("spec", {}).get("template", {}).get("spec")
    if kind in POD_TEMPLATE_KINDS:
        return spec.get("template", {}).get("spec")
    return None


def document_rows(scope, documents):
    workloads, roles, transports = [], [], []
    for document in documents:
        if not isinstance(document, dict) or not document.get("kind"):
            continue
        subject = f"{scope} {identity(document)}"
        spec = pod_spec(document)
        if spec is not None:
            defaults = spec.get("securityContext") or {}
            containers = []
            for field in CONTAINER_FIELDS:
                for container in spec.get(field) or []:
                    security = container.get("securityContext") or {}
                    containers.append({
                        "name": container["name"],
                        "privileged": security.get("privileged", False),
                        "can_escalate": security.get("allowPrivilegeEscalation", True),
                        "runs_as_root": security.get("runAsUser", defaults.get("runAsUser")) == 0,
                    })
            workloads.append({
                "subject": subject, "containers": containers,
                "host_network": spec.get("hostNetwork", False),
                "host_pid": spec.get("hostPID", False),
                "host_ipc": spec.get("hostIPC", False),
                "host_path": any("hostPath" in volume for volume in spec.get("volumes") or []),
                "host_ports": any(port.get("hostPort", 0) > 0 for field in CONTAINER_FIELDS
                                  for container in spec.get(field) or [] for port in container.get("ports") or []),
            })
        if document["kind"] in {"Role", "ClusterRole"}:
            wildcard = any(isinstance(value, str) and "*" in value for rule in document.get("rules") or []
                           for field in ("apiGroups", "resources", "verbs", "nonResourceURLs")
                           for value in rule.get(field) or [])
            roles.append({"subject": subject, "wildcard": wildcard})
        if spec is not None or document["kind"] in {"ConfigMap", "Prometheus", "Alertmanager", "Ingress",
                                                   "Service", "ServiceMonitor", "PodMonitor"}:
            row = transport_rows(subject, document)
            if row["plaintext_service"] or row["database_tls_modes"]:
                transports.append(row)
    return workloads, roles, transports


def helm_documents(chart, values=(), *, name=None, namespace=None):
    command = ["helm", "template", name or chart.name, str(chart), "--namespace", namespace or chart.name, "--include-crds"]
    for file in values:
        command.extend(["-f", str(file)])
    return list(yaml.load_all(execute(*command), Loader=ManifestLoader))


def local_reference(root, base, name):
    if not isinstance(name, str) or not name or Path(name).is_absolute() or "://" in name:
        raise CollectionError("renderer inputs must reference pinned local source files")
    path = (base / name).resolve()
    if not path.is_relative_to(root) or not path.exists():
        raise CollectionError("renderer input is outside the pinned source tree or missing")
    return path


def kustomize_documents(root, path):
    """Render a local manifest operand after checking each referenced input."""
    config = read_yaml(path)
    supported = {"apiVersion", "kind", "namespace", "helmGlobals", "helmCharts", "patches", "resources"}
    if not isinstance(config, dict) or set(config) - supported:
        raise CollectionError("unsupported kustomization inputs")
    location = path.parent
    chart_home = local_reference(root, location, (config.get("helmGlobals") or {}).get("chartHome", "charts")) \
        if config.get("helmCharts") else location
    for chart in config.get("helmCharts") or []:
        if set(chart) - {"name", "releaseName", "namespace", "includeCRDs", "valuesFile", "version"}:
            raise CollectionError("unsupported kustomization chart input")
        vendored = local_reference(root, chart_home, chart["name"])
        if not (vendored / "Chart.yaml").is_file():
            raise CollectionError("kustomization chart is not vendored")
        if chart.get("valuesFile"):
            local_reference(root, location, chart["valuesFile"])
    for patch in config.get("patches") or []:
        if "path" in patch and not local_reference(root, location, patch["path"]).is_file():
            raise CollectionError("kustomization patch is not a regular file")
    for name in config.get("resources") or []:
        if not local_reference(root, location, name).is_file():
            raise CollectionError("nested or remote kustomization resources are unsupported")
    return list(yaml.load_all(execute("kubectl", "kustomize", str(location), "--enable-helm",
                                     "--load-restrictor", "LoadRestrictionsNone"),
                              Loader=ManifestLoader))


def application_values(value, labels, annotations):
    """Resolve the platform's generated literal references for offline rendering."""
    if isinstance(value, dict):
        return {key: application_values(member, labels, annotations) for key, member in value.items()}
    if isinstance(value, list):
        return [application_values(member, labels, annotations) for member in value]
    if not isinstance(value, str):
        return value

    def replace(match):
        expression = match[1]
        direct = re.fullmatch(r"\.metadata\.(labels|annotations)\.([a-z0-9_]+)", expression)
        if direct:
            return (labels if direct[1] == "labels" else annotations)[direct[2]]
        optional = re.fullmatch(r'index \.metadata\.annotations "([a-z0-9_]+)" \| default ""', expression)
        if optional:
            return annotations.get(optional[1], "")
        raise CollectionError("unsupported generated application value reference")

    return re.sub(r"\{\{\s*(.*?)\s*\}\}", replace, value)


def runtime_shape(deployment, kind, environment, region, revision):
    """Use non-secret stand-ins for deployment outputs that affect chart rendering."""
    prefix = "regional" if kind == "regional-cluster" else "mc01"
    labels = {"cluster_type": kind, "environment": environment, "region_deployment": region,
              "aws_region": region, "cluster_name": prefix}
    account = "1" * 12
    target_group = f"arn:aws:elasticloadbalancing:{region}:{account}:targetgroup/sample/example"
    annotations = {
        "aws_account_id": account, "image_registry_account_id": account, "rc_aws_account_id": account,
        "management_clusters": "mc01", "git_revision": revision,
        "api_target_group_arn": target_group, "oidc_cloudfront_domain": "sample.invalid",
        "redis_endpoint": "cache.sample.invalid" if deployment.get("enable_rate_limit_redis") else "",
        "oidc_bucket_name": "sample-bucket", "rhobs_api_url": "https://metrics.sample.invalid",
        "dns_zone_operator_role_arn": f"arn:aws:iam::{account}:role/sample",
        "oidc_key_reader_role_arn": f"arn:aws:iam::{account}:role/sample",
        "thanos_kms_key_arn": f"arn:aws:kms:{region}:{account}:key/sample",
        "loki_kms_key_arn": f"arn:aws:kms:{region}:{account}:key/sample",
        "thanos_target_group_arn": target_group, "thanos_query_target_group_arn": target_group,
        "loki_distributor_target_group_arn": target_group, "loki_query_frontend_target_group_arn": target_group,
        "vpc_id": "vpc-" + "0" * 17,
    }
    for name in ("grafana", "prometheus", "thanos", "argocd"):
        annotations[f"sre_{name}_target_group_arn"] = target_group if deployment.get("enable_sre_tools_gateway") else ""
    return labels, annotations


def overlay_documents(base, overlays):
    """The later declared application source wins for a duplicate manifest key."""
    output = {}
    for document in base + overlays:
        if isinstance(document, dict) and document.get("kind"):
            output[(str(document.get("apiVersion", "")).split("/")[0], identity(document))] = document
    return list(output.values())


def platform_documents(root, temp, environment, regions, revision):
    documents, problems, renders = [], [], []
    for region in regions:
        deploy = root / "deploy" / environment / region
        try:
            with (deploy / "pipeline-regional-cluster-inputs/terraform.json").open() as stream:
                deployment = json.load(stream)
            if deployment.get("environment") != environment or deployment.get("region") != region:
                raise ValueError("deployment inputs name a different scope")
            terraform_inputs = sorted(deploy.glob("pipeline*-inputs/*.json"))
            if not terraform_inputs:
                raise ValueError("no generated deployment inputs")
            for path in terraform_inputs:
                if not isinstance(json.loads(path.read_text()), dict):
                    raise ValueError("invalid generated deployment input")
            renders.extend(str(path.relative_to(root)) for path in terraform_inputs)
        except (ValueError, TypeError, KeyError, OSError):
            problems.append(f"could not validate generated infrastructure inputs for {environment}/{region}")
            continue
        for kind in CLUSTER_TYPES:
            scope = f"{environment}/{region}/{kind}"
            try:
                href = deploy / f"argocd-bootstrap-{kind}/applicationset.yaml"
                application_set = read_yaml(href)
                definition = application_set["spec"]["template"]["spec"]
                helm = definition["sources"][0]["helm"]
                layers = deploy / f"argocd-values-{kind}.yaml"
                read_yaml(layers)
                labels, annotations = runtime_shape(deployment, kind, environment, region, revision)
                runtime = application_values(helm["valuesObject"], labels, annotations)
                values = temp / f"{region}-{kind}.yaml"
                values.write_text(yaml.safe_dump(runtime))
                roots = [root / "argocd/config" / name for name in (kind, "shared")]
                if any(not location.is_dir() for location in roots):
                    raise CollectionError("application source directories are missing")
            except (*YAML_ERRORS, CollectionError):
                problems.append(f"could not prepare pinned application inputs for {scope}")
                continue
            for chart in sorted(path for location in roots for path in location.iterdir() if path.is_dir()):
                stem = f"{scope}/{chart.name}"
                try:
                    overlay = chart / f"values-{kind}.yaml"
                    chart_layers = [overlay] if overlay.is_file() else []
                    base = helm_documents(chart, [*chart_layers, layers, values]) if (chart / "Chart.yaml").exists() else []
                    operand = chart / "kustomization.yaml"
                    extra = kustomize_documents(root, operand) if operand.exists() else []
                    if not (base or extra):
                        raise CollectionError("application produced no objects")
                    documents.append((stem, overlay_documents(base, extra)))
                    renders.append(stem)
                except (*YAML_ERRORS, CollectionError):
                    problems.append(f"could not render {stem} with the pinned values and operands")
    return documents, renders, problems


def chart_references(gh, root, source_revision, repository, documents, temporary, allowed):
    """Render the immutable chart sources selected by generated application manifests."""
    renders, findings, sources = [], [], []
    pinned = {(repository, source_revision): root}
    with ExitStack() as stack:
        for scope, manifests in documents:
            for item in manifests:
                if item.get("kind") != "Application":
                    continue
                name = item["metadata"]["name"]
                label = f"{scope}/{name}"
                spec = item["spec"]
                if not isinstance(spec, dict):
                    findings.append(f"could not read declared application {label}")
                    continue
                entries = spec.get("sources") or [spec.get("source")]
                for entry in entries:
                    if not isinstance(entry, dict) or not entry.get("path"):
                        findings.append(f"application {label} has an unsupported remote or path-free source")
                        continue
                    try:
                        raw = str(entry.get("repoURL", "")).removesuffix(".git")
                        match = re.fullmatch(r"https://github\.com(?::443)?/([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", raw)
                        if not match or match[1] not in allowed:
                            raise CollectionError("application source is outside the declared repositories")
                        origin, selected = match[1], str(entry["targetRevision"])
                        if SHA_RE.fullmatch(selected):
                            revision = selected
                        else:
                            ref = quote(selected, safe="")
                            revision = gh.api(f"repos/{origin}/commits/{ref}", "--jq", "{sha}")["sha"]
                            if not SHA_RE.fullmatch(revision):
                                raise CollectionError("could not pin the application source revision")
                        key = origin, revision
                        if key not in pinned:
                            pinned[key] = stack.enter_context(checkout(origin, revision))
                        origin_root = pinned[key].resolve()
                        chart = local_reference(origin_root, origin_root, entry["path"])
                        if not (chart / "Chart.yaml").is_file():
                            raise CollectionError("application source is not a vendored chart")
                        helm = entry.get("helm") or {}
                        if set(helm) - {"values", "valuesObject", "valueFiles", "releaseName"}:
                            raise CollectionError("application has unsupported Helm overrides")
                        values = [local_reference(origin_root, chart, path) for path in helm.get("valueFiles") or []]
                        for field in ("values", "valuesObject"):
                            if field in helm:
                                override = temporary / f"override-{len(sources)}-{field}.yaml"
                                data = yaml.safe_load(helm[field]) if field == "values" else helm[field]
                                if not isinstance(data, dict):
                                    raise CollectionError("application override must be a mapping")
                                override.write_text(yaml.safe_dump(data))
                                values.append(override)
                        output = helm_documents(chart, values, name=helm.get("releaseName") or name,
                                                namespace=(spec.get("destination") or {}).get("namespace"))
                        if any(doc.get("kind") == "Application" for doc in output if isinstance(doc, dict)):
                            raise CollectionError("nested application sources require coverage")
                        renders.append((label, output))
                        sources.append({"repository": origin, "revision": revision, "path": entry["path"], "scope": label})
                    except (*YAML_ERRORS, GhError, CollectionError):
                        findings.append(f"could not render the pinned chart source for application {label}")
    return renders, sources, findings


def repository_documents(root, *, consumer_charts=()):
    documents, renders, problems = [], [], []
    charts = [path for path in root.rglob("Chart.yaml") if is_source(path, root)]
    for chart in charts:
        name = str(chart.parent.relative_to(root))
        if name in consumer_charts:
            continue
        try:
            documents.append((name, helm_documents(chart.parent)))
            renders.append(name)
        except (*YAML_ERRORS, CollectionError):
            problems.append(f"could not render pinned chart {name}")
    for directory in ("manifests", "deploy", "config"):
        for file in sorted((root / directory).rglob("*.y*ml")):
            if not is_source(file, root) or any(file.is_relative_to(chart.parent) for chart in charts):
                continue
            name = str(file.relative_to(root))
            try:
                docs = [doc for doc in yaml.safe_load_all(file.read_text())
                        if isinstance(doc, dict) and doc.get("apiVersion") and doc.get("kind")]
                if docs:
                    documents.append((name, docs))
                    renders.append(name)
            except YAML_ERRORS:
                problems.append(f"could not interpret pinned manifest {name}")
    return documents, renders, problems


def configuration(root, temp, environment, regions, revision, *, platform=False, repository=None, gh=None,
                  allowed_repositories=(), consumer_charts=(), environment_snapshot=None):
    root = root.resolve()
    sources = sorted(path for path in root.rglob("*") if is_source(path, root) and source_file(str(path.relative_to(root))))
    terraform, providers, transports, problems = [], [], [], []
    wrappers = {}
    try:
        hcl = [path for path in sources if path.name.endswith(".tf") or path.name == ".terraform.lock.hcl"]
        parsed = parse_hcl(hcl)
        tf = {path: doc for path, doc in parsed.items() if path.suffix == ".tf"}
        tf.update({path: json.loads(path.read_text()) for path in sources if path.name.endswith(".tf.json")})
        locks = {path: doc for path, doc in parsed.items() if path.name == ".terraform.lock.hcl"}
        terraform = sorted(str(path.relative_to(root)) for path in tf)
        wrappers, wrapper_problems = terragrunt_roots(root, environment_snapshot or environment)
        problems.extend(wrapper_problems)
        providers = provider_rows(root, tf, locks, wrappers)
        for path, data in tf.items():
            row = transport_rows(str(path.relative_to(root)), data)
            if row["plaintext_service"] or row["database_tls_modes"]:
                transports.append(row)
    except (*YAML_ERRORS, CollectionError):
        problems.append("could not read all infrastructure root and provider lock inputs")
    if platform:
        docs, renders, render_problems = platform_documents(root, temp, environment, regions, revision)
        children, chart_sources, nested_problems = chart_references(
            gh, root, revision, repository, docs, temp, allowed_repositories
        )
        docs.extend(children)
        renders.extend(name for name, _ in children)
        render_problems.extend(nested_problems)
    else:
        docs, renders, render_problems = repository_documents(root, consumer_charts=consumer_charts)
        renders.extend(str(path.relative_to(root)) for path in wrappers)
        chart_sources = []
    problems.extend(render_problems)
    workloads, roles = [], []
    for scope, manifests in docs:
        try:
            pods, permissions, connections = document_rows(scope, manifests)
            workloads.extend(pods)
            roles.extend(permissions)
            transports.extend(connections)
        except (ValueError, TypeError, KeyError, AttributeError):
            problems.append(f"could not normalize rendered settings for {scope}")
    return {"source_files": len(sources), "terraform_files": len(terraform), "renders": renders,
            "providers": providers, "workloads": workloads, "roles": roles, "transports": transports,
            "problems": problems, "chart_sources": chart_sources}
