from auditops.core.models import Test
import boto3, os, shutil, json, logging

logger = logging.getLogger(__name__)


def create_test(tester, metadata, sample_based_test=True):
    test = Test(**metadata)

    if not tester.exclusions:
        # Exclusions file was not set. Proceed with test
        return test
    
    exclusion = tester.exclusions.get_test_exclusion(test.test_id)
    if exclusion:
        test.is_excluded = True
        test.comments = exclusion.rationale

    if not sample_based_test:
        test.sample_based_test = False

    return test


def get_secret(secrets_client, secret_arn):
    logger.info(f"Retrieving secret: {secret_arn}")

    response = secrets_client.get_secret_value(
        SecretId=secret_arn
    )

    secret = response["SecretString"]

    try:
        return json.loads(secret)
    except json.JSONDecodeError:
        logger.info(f"Secret does not contain valid JSON: {secret_arn}")

        return secret


def combine_audits(*, audits, audit_folder="combined", title="Internal Audit Report", executive_summary=None, company_name=None):
    logger.info("Combining audit reports.")

    if not audits:
        raise ValueError("At least one audit is required.")

    # Use the first audit as the report container, then combine its test results
    # with the results from the other provider audits.
    combined_audit = audits[0]

    combined_audit.title = title
    combined_audit.audit_folder = audit_folder
    if company_name:
        combined_audit.company_name = company_name
    combined_audit.config = None
    combined_audit.executive_summary = executive_summary

    combined_audit.scope = [
        scope
        for audit in audits
        for scope in audit.scope
    ]

    combined_audit.test_results = [
        test
        for audit in audits
        for test in audit.test_results
    ]

    return combined_audit

def evaluate_tags(sample, required_tags, actual_resource_tags):
    """
    Evaluates required tags against resource tags (S3, RDS, EC2, etc).

    Args:
        sample (Sample): The sample object to update with results.
        required_tags (list): List of required tag keys.
        resource_tags (dict): Dictionary of tag key/value pairs from the resource.

    Returns:
        None. Updates sample.is_passing and sample.comments in-place.
    """    
    # Normalize keys to lowercase for comparison
    actual_resource_tags_lower = {k.lower(): v for k, v in actual_resource_tags.items()}

    missing_tags = []
    empty_tags = []

    for key in required_tags:
        key_lower = key.lower()
        if key_lower not in actual_resource_tags_lower:
            missing_tags.append(key)
        elif actual_resource_tags_lower[key_lower].strip() == "":
            empty_tags.append(key)

    if not missing_tags and not empty_tags:
        sample.is_passing = True
    else:
        if missing_tags:
            sample.comments += f"Missing tags: {missing_tags}. "
        if empty_tags:
            sample.comments += f"Empty tag values: {empty_tags}."

def aws_create_session(session_name="auditops-assume-role", role_arn=None, external_id=None):
    # No role provided, use local credentials.
    if not role_arn and not external_id:
        logger.info(f"New session created using local Boto3 credentials.")
        return boto3.Session()

    # TODO: Fail hard if role_arn doesn't work....

    # Check if role_arn and external_id are set.
    if not (role_arn and external_id):
        raise ValueError("Both 'role_arn' and 'external_id' must be set in the environment to assume a role.")
    
    creds = aws_assume_role(role_arn, external_id, session_name)
    logger.info(f"New session created using IAM role.")

    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"]
    )

def aws_assume_role(role_arn, external_id, session_name):
    sts = boto3.client("sts")
    try:
        response = sts.assume_role(
            RoleArn=role_arn,
            ExternalId=external_id,
            RoleSessionName=session_name
        )
    except ClientError as e:
        raise RuntimeError(
            f"Failed to assume role {role_arn}: "
            f"{e.response['Error']['Message']}"
        ) from e

    return response["Credentials"]