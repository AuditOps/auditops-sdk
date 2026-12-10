from auditops.core.models import Sample
from auditops.core.utils import create_test


def check_rds_auto_minor_version_upgrade(tester):
    metadata = {
        "test_id": "aws-rds-004",
        "test_description": "RDS instances have automatic minor version upgrades enabled.",
        "risk_rating": 1,
        "test_procedures": [
            "Performed the following for each in-scope region:"
            "- Obtained a list of RDS instances by calling the [describe_db_instances()](https://docs.aws.amazon.com/boto3/latest/reference/services/rds/client/describe_db_instances.html) Boto3 method.",
            "- Saved the list of RDS instances: rds/[region_name]/db_instances.json.",
            "- Inspected the `AutoMinorVersionUpgrade` property for each RDS instance to determine if it was set to `true`."
        ],
        "test_attributes": [],
        "table_headers": ["Region", "DB Instance", "Result", "Comments"],
        "remediation_url": "https://github.com/ajdehn/AWS-Audit-Playbook/tree/main/test_library/aws/aws-rds-004#remediation-guidance"        
    }

    test = create_test(tester, metadata)

    for region in tester.config.in_scope_regions:
        instances = tester.read(f"rds/{region}/db_instances.json")

        if not instances:
            return test.fail(f"ERROR: Unable to retrieve required evidence (rds/{region}/db_instances.json).")

        for db_instance in instances.get("DBInstances", []):
            sample = Sample(
                sample_id={
                    "region": region,
                    "db_instance": db_instance["DBInstanceIdentifier"],
                }
            )

            sample.is_passing = db_instance.get("AutoMinorVersionUpgrade", False)

            if not sample.is_passing:
                sample.comments = "Automatic minor version upgrades are not enabled."

            test.samples.append(sample)

    test.evaluate_samples(
        tester.exclusions,
        failure_message = "RDS instance(s) do not have automatic minor version upgrades enabled."
    )

    return test