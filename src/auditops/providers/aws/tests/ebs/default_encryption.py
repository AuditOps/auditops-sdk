from auditops.core.models import Sample
from auditops.core.utils import create_test


def check_ebs_default_encryption(tester):
    metadata = {
        "test_id": "aws-ebs-001",
        "test_description": "EBS volumes must have default encryption enabled in each region.",
        "risk_rating": 2,
        "test_procedures": [
            "Performed the following steps for each in-scope region:",
            "- Obtained the EBS default encryption settings by calling the [get_ebs_encryption_by_default()](https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/ec2/client/get_ebs_encryption_by_default.html) Boto3 method.",
            "- Saved the EBS default encryption settings: ec2/[region_name]/ebs_encryption_by_default.json.",
            "- Inspected the EBS default encryption settings to determine whether the `EbsEncryptionByDefault` property was set to `true`."
        ],
        "test_attributes": [],
        "table_headers": ["Region", "Result", "Comments"],
        "framework_refs": [
            "ACQ-B16"
        ],        
    }

    test = create_test(tester, metadata)

    for region in tester.config.in_scope_regions:
        default_encryption = tester.read(f"ec2/{region}/ebs_encryption_by_default.json")

        if not default_encryption:
            return test.fail(f"ERROR: Unable to retrieve required evidence (ec2/{region}/ebs_encryption_by_default.json).")

        sample = Sample(sample_id={"region": region})

        sample.is_passing = default_encryption.get("EbsEncryptionByDefault")

        if not sample.is_passing:
            sample.comments = "EBS default encryption is not enabled in this region."

        test.samples.append(sample)

    test.evaluate_samples(
        tester.exclusions,
        failure_message="region(s) do not have EBS default encryption enabled."
    )

    return test