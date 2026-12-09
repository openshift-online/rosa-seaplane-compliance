"""Read expiry and managed renewal status for certificates attached to AWS resources."""

import re

from collectors.aws.client import AwsError
from lib.day_window import utc_iso

KEY_TYPES = "RSA_1024,RSA_2048,RSA_3072,RSA_4096,EC_prime256v1,EC_secp384r1,EC_secp521r1"
CERTIFICATE_STATUSES = ("PENDING_VALIDATION", "ISSUED", "INACTIVE", "EXPIRED",
                        "VALIDATION_TIMED_OUT", "REVOKED", "FAILED")
RENEWAL_STATUSES = {"PENDING_AUTO_RENEWAL", "PENDING_VALIDATION", "SUCCESS", "FAILED"}
CERTIFICATE_ARN = re.compile(r"arn:aws[a-z-]*:acm:([a-z0-9-]+):[0-9]{12}:certificate/([a-zA-Z0-9-]+)")


def normalize(certificate, identifier, problems):
    expires_at = None
    status = certificate.get("Status")
    renewal = certificate.get("RenewalSummary")
    renewal_status = None
    try:
        expiry = certificate["NotAfter"]
        if type(expiry) not in (str, int, float):
            raise ValueError("invalid expiry")
        expires_at = utc_iso(expiry)
    except (KeyError, ValueError, OverflowError, OSError):
        problems.append(f"expiry could not be verified for {identifier}")
    if status not in CERTIFICATE_STATUSES:
        status = None
        problems.append(f"certificate status could not be verified for {identifier}")
    if renewal is not None:
        value = renewal.get("RenewalStatus") if isinstance(renewal, dict) else None
        if isinstance(value, str) and value in RENEWAL_STATUSES:
            renewal_status = value
        else:
            problems.append(f"renewal status could not be verified for {identifier}")
    return {"id": identifier, "expires_at": expires_at, "status": status, "renewal_status": renewal_status}


def in_use_certificates(aws, region):
    """Report partial evidence while retaining every certificate that could be assessed."""
    evidence = {"region": region, "listed": None, "certificates": [], "problems": []}
    problems = evidence["problems"]
    try:
        response = aws.call("acm", "list-certificates", "--region", region,
                            "--includes", f"keyTypes={KEY_TYPES}",
                            "--certificate-statuses", *CERTIFICATE_STATUSES,
                            "--certificate-key-pair-origins", "AWS_MANAGED", "CUSTOMER_PROVIDED", "ACME",
                            region=region)
        summaries = response.get("CertificateSummaryList")
    except (AwsError, OSError, ValueError, AttributeError):
        summaries = None
    if not isinstance(summaries, list):
        problems.append("ACM certificate inventory could not be read")
        return evidence
    evidence["listed"] = len(summaries)
    for summary in summaries:
        if not isinstance(summary, dict):
            problems.append("ACM inventory contained an invalid certificate summary")
            continue
        listed_use = summary.get("InUse")
        if listed_use is False:
            continue
        arn = summary.get("CertificateArn")
        match = CERTIFICATE_ARN.fullmatch(arn) if isinstance(arn, str) else None
        if not match or match[1] != region:
            problems.append("ACM inventory contained an invalid regional certificate ARN")
            continue
        identifier = match[2]
        try:
            response = aws.call("acm", "describe-certificate", "--region", region, "--certificate-arn", arn,
                                region=region)
            certificate = response.get("Certificate")
        except (AwsError, OSError, ValueError, AttributeError):
            certificate = None
        if not isinstance(certificate, dict) or certificate.get("CertificateArn") != arn:
            problems.append(f"certificate details could not be read for {identifier}")
            continue
        if listed_use is not True:
            attachments = certificate.get("InUseBy")
            if not isinstance(attachments, list) or not all(isinstance(item, str) for item in attachments):
                problems.append(f"certificate attachment could not be verified for {identifier}")
                continue
            if not attachments:
                continue
        evidence["certificates"].append(normalize(certificate, identifier, problems))
    return evidence
