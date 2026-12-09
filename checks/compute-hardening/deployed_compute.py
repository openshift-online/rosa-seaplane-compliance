"""Normalize active instance, launch template, and service hardening evidence."""

from collections import defaultdict

from collectors.aws.client import AwsError
from collectors.runtime import CollectionError, mask_account_ids


TEMPLATE_ID_TAG = "aws:ec2launchtemplate:id"
TEMPLATE_VERSION_TAG = "aws:ec2launchtemplate:version"
KARPENTER_TAGS = {"karpenter.k8s.aws/ec2nodeclass", "karpenter.sh/nodeclaim", "karpenter.sh/nodepool"}
NAMESPACE_OPTIONS = {
    "networkMode": ("network", {"host", "bridge", "awsvpc", "none", "default"}),
    "pidMode": ("process", {"host", "task"}),
    "ipcMode": ("IPC", {"host", "task", "none"}),
}


def rows(document, key):
    values = document.get(key) if isinstance(document, dict) else None
    if not isinstance(values, list) or document.get("NextToken") or document.get("nextToken"):
        raise CollectionError(f"missing or truncated {key} collection")
    return values


def name(resource):
    return mask_account_ids(resource.rsplit("/", 1)[-1])


def read(aws, region, problems, subject, service, operation, *args):
    try:
        return aws.call(service, operation, *args, "--region", region, region=region)
    except (AwsError, ValueError):
        problems.append(f"{subject}: {operation} failed")
        return None


def metadata_tokens(options):
    if isinstance(options, dict) and options.get("HttpTokens") in ("required", "optional"):
        return options["HttpTokens"] == "required"
    return None


def read_instances(aws, region, problems):
    response = read(aws, region, problems, "instances", "ec2", "describe-instances",
                    "--filters", "Name=instance-state-name,Values=running")
    if response is None:
        return []
    findings = []
    for reservation in rows(response, "Reservations"):
        try:
            instances = rows(reservation, "Instances")
        except CollectionError as error:
            problems.append(f"instances: {error}")
            continue
        for instance in instances:
            if not isinstance(instance, dict) or not isinstance(instance.get("InstanceId"), str):
                problems.append("a running instance has no usable identifier")
                continue
            instance_id = instance["InstanceId"]
            options = instance.get("MetadataOptions")
            effective = isinstance(options, dict) and options.get("State") == "applied"
            required = metadata_tokens(options) if effective else None
            if required is None:
                problems.append(f"{instance_id}: applied metadata token setting is unavailable")
            tags = {tag["Key"]: tag.get("Value") for tag in instance.get("Tags", [])
                    if isinstance(tag, dict) and isinstance(tag.get("Key"), str)}
            template_id, version = tags.get(TEMPLATE_ID_TAG), tags.get(TEMPLATE_VERSION_TAG)
            karpenter = bool(KARPENTER_TAGS & tags.keys())
            launch = None
            if (isinstance(template_id, str) and template_id.startswith("lt-")
                    and isinstance(version, str) and version.isascii() and version.isdecimal() and int(version) > 0):
                launch = {"id": template_id, "version": int(version)}
            elif karpenter or TEMPLATE_ID_TAG in tags or TEMPLATE_VERSION_TAG in tags:
                problems.append(f"{instance_id}: launch-template lineage is incomplete")
            findings.append({"id": instance_id, "metadata_tokens_required": required,
                             "karpenter": karpenter, "launch_template": launch})
    return findings


def read_launch_templates(aws, region, instances, problems):
    references = defaultdict(list)
    for instance in instances:
        if ref := instance["launch_template"]:
            references[ref["id"], ref["version"]].append(instance)
    evidence = []
    for (template_id, version), nodes in sorted(references.items()):
        reference = f"{template_id} version {version}"
        try:
            response = aws.call("ec2", "describe-launch-template-versions", "--launch-template-id", template_id,
                                "--versions", str(version), "--region", region, region=region)
        except (AwsError, ValueError) as error:
            absent = any(f"({code})" in str(error) for code in (
                "InvalidLaunchTemplateId.NotFound", "InvalidLaunchTemplateId.VersionNotFound",
            ))
            if absent and all(node["karpenter"] and node["metadata_tokens_required"] is not None for node in nodes):
                evidence.append({"id": template_id, "version": version, "retired": True,
                                 "metadata_tokens_required": None})
            else:
                problems.append(f"{reference}: describe-launch-template-versions failed")
            continue
        try:
            versions = rows(response, "LaunchTemplateVersions")
        except CollectionError as error:
            problems.append(f"{reference}: {error}")
            continue
        matches = [row for row in versions if isinstance(row, dict)
                   and row.get("LaunchTemplateId") == template_id and row.get("VersionNumber") == version]
        if len(matches) != 1:
            problems.append(f"{reference}: requested revision was not returned uniquely")
            continue
        settings = matches[0].get("LaunchTemplateData")
        required = metadata_tokens(settings.get("MetadataOptions")) if isinstance(settings, dict) else None
        if required is None:
            problems.append(f"{reference}: template metadata token requirement is unavailable")
        evidence.append({"id": template_id, "version": version, "metadata_tokens_required": required})
    return evidence


def service_revisions(service, problems):
    subject = name(service["serviceArn"])
    count = service.get("runningCount")
    if type(count) is not int or count < 0:
        problems.append(f"{subject}: service running task count is unavailable")
        count = 0
    revisions = set()
    if count > 0:
        primary = service.get("taskDefinition")
        if isinstance(primary, str) and primary:
            revisions.add(primary)
        else:
            problems.append(f"{subject}: primary task definition is unavailable")
    deployment_totals = []
    for field in ("deployments", "taskSets"):
        total = 0
        deployments = service.get(field, [])
        if not isinstance(deployments, list) or not all(isinstance(item, dict) for item in deployments):
            problems.append(f"{subject}: {field} are unavailable")
            continue
        for deployment in deployments:
            running = deployment.get("runningCount")
            definition = deployment.get("taskDefinition")
            if type(running) is not int or running < 0:
                problems.append(f"{subject}: a {field} running task count is unavailable")
            elif running > 0:
                total += running
                if isinstance(definition, str) and definition:
                    revisions.add(definition)
                else:
                    problems.append(f"{subject}: a running {field} revision is unavailable")
        deployment_totals.append(total)
    if max(deployment_totals, default=0) != count:
        problems.append(f"{subject}: deployment task counts do not match the running service total")
    return sorted(revisions)


def read_services(aws, region, problems):
    response = read(aws, region, problems, "service clusters", "ecs", "list-clusters")
    if response is None:
        return [], set()
    services, definitions = [], set()
    for cluster in rows(response, "clusterArns"):
        try:
            listed = read(aws, region, problems, name(cluster), "ecs", "list-services", "--cluster", cluster)
            if listed is None:
                continue
            arns = rows(listed, "serviceArns")
        except CollectionError as error:
            problems.append(f"{name(cluster)}: {error}")
            continue
        # ECS DescribeServices accepts at most ten services in one call.
        for first in range(0, len(arns), 10):
            batch = arns[first:first + 10]
            observed = read(aws, region, problems, name(cluster), "ecs", "describe-services", "--cluster", cluster,
                            "--services", *batch)
            if observed is None:
                continue
            returned = {row.get("serviceArn"): row for row in observed.get("services", [])
                        if isinstance(row, dict) and isinstance(row.get("serviceArn"), str)}
            if observed.get("failures") or set(batch) != returned.keys():
                problems.append(f"{name(cluster)}: deployments for some listed services are unavailable")
            for arn in batch:
                if arn not in returned:
                    continue
                revisions = service_revisions(returned[arn], problems)
                if revisions:
                    definitions.update(revisions)
                    services.append({"cluster": name(cluster), "name": name(arn),
                                     "revisions": sorted(name(revision) for revision in revisions)})
    return services, definitions


def read_task_definition(aws, region, revision, problems):
    response = read(aws, region, problems, name(revision), "ecs", "describe-task-definition",
                    "--task-definition", revision)
    if response is None:
        return None
    definition = response.get("taskDefinition")
    if not isinstance(definition, dict) or definition.get("taskDefinitionArn") != revision:
        problems.append(f"{name(revision)}: requested task definition revision was not returned")
        return None
    hosts = []
    for field, (namespace, allowed) in NAMESPACE_OPTIONS.items():
        setting = definition.get(field)
        if setting == "host":
            hosts.append(namespace)
        elif setting is not None and setting not in allowed:
            problems.append(f"{name(revision)}: unrecognized {namespace} namespace setting")
    containers = []
    listed = definition.get("containerDefinitions")
    if not isinstance(listed, list) or not listed:
        problems.append(f"{name(revision)}: container definitions are unavailable")
        listed = []
    for container in listed:
        if not isinstance(container, dict) or not isinstance(container.get("name"), str):
            problems.append(f"{name(revision)}: a container has no usable name")
            continue
        container_name = name(container["name"])
        privileged = container.get("privileged", False)
        read_only_root = container.get("readonlyRootFilesystem", False)
        if type(privileged) is not bool or type(read_only_root) is not bool:
            problems.append(f"{name(revision)}: {container_name} has an unrecognized hardening setting")
        containers.append({"name": container_name,
                           "privileged": privileged if type(privileged) is bool else None,
                           "read_only_root": read_only_root if type(read_only_root) is bool else None})
    return {"revision": name(revision), "host_namespaces": hosts, "containers": containers}


def collect_region(aws, region):
    problems = []
    try:
        instances = read_instances(aws, region, problems)
    except CollectionError as error:
        problems.append(f"instances: {error}")
        instances = []
    templates = read_launch_templates(aws, region, instances, problems)
    try:
        services, revisions = read_services(aws, region, problems)
    except CollectionError as error:
        problems.append(f"services: {error}")
        services, revisions = [], set()
    definitions = [definition for revision in sorted(revisions)
                   if (definition := read_task_definition(aws, region, revision, problems)) is not None]
    return {"region": region, "instances": instances, "launch_templates": templates, "services": services,
            "task_definitions": definitions, "problems": sorted(set(problems))}
