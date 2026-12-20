from datetime import datetime, timezone
from auditops.core.models import Sample
from auditops.core.utils import create_test


def check_iam_user_mfa(tester):
    metadata = {
        "test_id": "aws-iam-003",
        "test_description": "IAM users with an active console password have MFA enabled.",
        "risk_rating": 3,
        "table_headers": ["User Name", "Result", "Comments"],
        "test_procedures": [
            "Obtained a list of IAM users by calling the [list_users()](https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/iam/client/list_users.html) Boto3 method.",
            "Saved the list of users: iam/users.json.",
            "Performed the following for each IAM user:",
            "- Obtained the login profile by calling the [get_login_profile()](https://docs.aws.amazon.com/boto3/latest/reference/services/iam/client/get_login_profile.html) Boto3 method.",
            "- Saved the login profile: iam/users/user_name/login_profile.json",
            "Performed the following for each IAM user with a login profile:",
            "- Obtained a list of MFA devices by calling the [list_mfa_devices()](https://docs.aws.amazon.com/boto3/latest/reference/services/iam/client/list_mfa_devices.html) Boto3 method.",
            "- Saved the list of MFA devices: iam/users/user_name/mfa_devices.json",
            "- Inspected the MFA device configuration to determine if at least one MFA device is assigned to each IAM user with a login profile."
        ],
        "test_attributes": []
    }

    test = create_test(tester, metadata)

    users = tester.read("iam/users.json")
    
    if not users:
        return test.fail("ERROR: Unable to retrieve required evidence (iam/users.json).")

    for user in users.get("Users", []):
        username = user["UserName"]

        login_profile = tester.read(
            f"iam/users/{username}/login_profile.json",
            optional=True,
        )

        # Skip users without console access.
        if not login_profile:
            continue

        sample = Sample(sample_id={"user_name": username})

        mfa_devices = tester.read(
            f"iam/users/{username}/mfa_devices.json"
        )

        if len(mfa_devices.get("MFADevices", [])) == 0:
            sample.comments = "Console password enabled but no MFA device assigned."

        sample.is_passing = len(mfa_devices.get("MFADevices", [])) > 0

        test.samples.append(sample)

    test.evaluate_samples(
        tester.exclusions,
        failure_message="IAM user(s) have an active console password but do not have MFA enabled."
    )

    return test