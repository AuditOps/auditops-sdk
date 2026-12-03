from auditops.core.models import Sample
from auditops.core.utils import create_test, evaluate_tags


def check_ec2_instance_tags(tester):
    if tester.config.ec2_required_tags is None:
        required_tags = tester.config.required_tags
    else:
        required_tags = tester.config.ec2_required_tags

    metadata = {
        "test_id": "aws-ec2-001",
        "test_description": (
            "EC2 instances must have required tags applied and tag values must not be empty."
        ),
        "risk_rating": 0,
        "test_procedures": [
            "Performed the following for each in-scope region:",
            "- Obtained a list of EC2 instances by calling the [describe_instances()](https://docs.aws.amazon.com/boto3/latest/reference/services/ec2/client/describe_instances.html) Boto3 method.",
            "- Saved the list of EC2 instances: ec2/[region_name]/instances.json.",
            f"- Inspected the `Tags` property for each EC2 instance to determine whether the following required tag keys existed and contained non-empty values: {required_tags}."
        ],
        "test_attributes": [],
        "framework_refs": [
            "FedRamp (KSI-PIY-GIV)",
            "ACQ-B17"
        ],
        "table_headers": ["Region", "Instance ID", "Result", "Comments"],
    }

    test = create_test(tester, metadata)

    for region in tester.config.in_scope_regions:
        instances = tester.read(f"ec2/{region}/instances.json")

        if not instances:
            return test.fail(f"ERROR: Unable to retrieve required evidence (ec2/{region}/instances.json).")
        
        for reservation in instances.get("Reservations", []):
            for instance in reservation.get("Instances", []):
                sample = Sample(
                    sample_id={
                        "region": region,
                        "instance_id": instance["InstanceId"],
                    }
                )

                instance_tags = {
                    tag["Key"]: tag.get("Value", "")
                    for tag in instance.get("Tags", [])
                }

                evaluate_tags(sample, required_tags, instance_tags)

                test.samples.append(sample)

    test.evaluate_samples(
        tester.exclusions,
        failure_message="EC2 instance(s) are missing required tags or have empty values."
    )

    return test