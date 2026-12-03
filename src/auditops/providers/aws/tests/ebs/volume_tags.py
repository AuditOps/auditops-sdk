from auditops.core.models import Sample
from auditops.core.utils import create_test, evaluate_tags


def check_ebs_volume_tags(tester):
    if tester.config.ebs_required_tags is None:
        required_tags = tester.config.required_tags
    else:
        required_tags = tester.config.ebs_required_tags

    metadata = {
        "test_id": "aws-ebs-003",
        "test_description": (
            "EBS volumes must have required tags applied and tag values must not be empty."
        ),
        "risk_rating": 0,
        "test_procedures": [
            "Performed the following for each in-scope region:",
            "- Obtained a list of EBS volumes by calling the [describe_volumes()](https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/ec2/client/describe_volumes.html) Boto3 method.",
            "- Saved the list of EBS volumes: ec2/[region_name]/volumes.json.",
            f"- Inspected the 'Tags' property of each EBS volume to determine whether the following tag keys exist and have non-empty values: {required_tags}"
        ],
        "test_attributes": [],
        "table_headers": ["Region", "Volume ID", "Result", "Comments"],
        "framework_refs": [
            "FedRamp (KSI-PIY-GIV)",
            "ACQ-B17",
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

            volume_tags = {
                tag["Key"]: tag.get("Value", "")
                for tag in volume.get("Tags", [])
            }

            evaluate_tags(sample, required_tags, volume_tags)

            test.samples.append(sample)

    test.evaluate_samples(
        tester.exclusions,
        failure_message="EBS volume(s) are missing required tags or have empty values."
    )

    return test