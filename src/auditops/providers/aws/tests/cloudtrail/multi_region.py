from auditops.core.utils import create_test


def check_cloudtrail_multi_region(tester):
    metadata = {
        "test_id": "aws-cloudtrail-001",
        "test_description": "At least one multi-region CloudTrail trail has logging enabled and log file validation configured.",
        "risk_rating": 3,
        "test_procedures": [
            "Obtained a list of trails by calling the [describe_trails()](https://docs.aws.amazon.com/boto3/latest/reference/services/cloudtrail/client/describe_trails.html) Boto3 method.",
            "Saved the list of trails: cloudtrail/trails.json.",
            "Performed the following steps for each multi-region trail:",
            "- Obtained the trail's logging status by calling the [get_trail_status()](https://docs.aws.amazon.com/boto3/latest/reference/services/cloudtrail/client/get_trail_status.html) Boto3 method.",
            "- Saved the trail's logging status: cloudtrail/trails/[trail_name]/trail_status.json.",
            "- Inspected the trail's logging status to determine whether the `IsLogging` property was set to `true`.",
            "- Inspected the trail configuration (from cloudtrail/trails.json) to determine whether the `LogFileValidationEnabled` property was set to `true`.",
            "This monitoring test is considered passing when at least one multi-region trail has logging enabled and log file validation configured.",
        ],
        "test_attributes": [],
        "framework_refs": ["ACQ-B09"]
    }

    test = create_test(tester, metadata, sample_based_test=False)

    trails = tester.read("cloudtrail/trails.json")

    if not trails:
        return test.fail("ERROR: Unable to retrieve required evidence (cloudtrail/trails.json).")

    for trail in trails.get("trailList", []):
        if not trail.get("IsMultiRegionTrail", False):
            continue
        status = tester.read(f"cloudtrail/trails/{trail['Name']}/trail_status.json", optional=True)
        if not status:
            return test.fail("ERROR: Unable to retrieve required evidence (cloudtrail/TRAIL_NAME/trail_status.json).")

        if (status.get("IsLogging", False) and trail.get("LogFileValidationEnabled", False)):
            test.is_passing = True
            return test

    return test.fail(
        "Exceptions Noted. No multi-region CloudTrail trail with logging enabled and log file validation configured was found."
    )