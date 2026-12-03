from auditops.core.models import Sample
from auditops.core.utils import create_test


def check_ebs_volume_encryption(tester):
    metadata = {
        "test_id": "aws-ebs-002",
        "test_description": "EBS volumes are encrypted at rest.",
        "risk_rating": 2,
        "test_procedures": [
            "Performed the following for each in-scope region:",
            "- Obtained a list of EBS volumes by calling the [describe_volumes()](https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/ec2/client/describe_volumes.html) Boto3 method.",
            "- Saved the list of EBS volumes: ec2/[region_name]/volumes.json.",
            "- Inspected the `Encrypted` property of each EBS volume to determine whether it was set to `true`."
        ],
        "test_attributes": [],
        "table_headers": ["Region", "Volume ID", "Result", "Comments"],
        "framework_refs": [
            "ACQ-B16"
        ],
    }

    test = create_test(tester, metadata)

    for region in tester.config.in_scope_regions:
        volumes = tester.read(f"ec2/{region}/volumes.json")

        if not volumes:
            return test.fail(f"ERROR: Unable to retrieve required evidence (ec2/{region}/volumes.json).")

        for volume in volumes.get("Volumes", []):
            sample = Sample(
                sample_id={
                    "region": region,
                    "volume_id": volume["VolumeId"],
                }
            )

            sample.is_passing = volume.get("Encrypted", False)

            if not sample.is_passing:
                sample.comments = "EBS volume is not encrypted."

            test.samples.append(sample)

    test.evaluate_samples(
        tester.exclusions,
        failure_message="EBS volume(s) are not encrypted."
    )

    return test