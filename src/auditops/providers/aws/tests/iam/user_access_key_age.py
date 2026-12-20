from datetime import datetime, timezone

from auditops.core.models import Sample
from auditops.core.utils import create_test


def check_iam_user_access_key_age(tester):
    max_age_days = tester.config.iam_access_key_max_age

    metadata = {
        "test_id": "aws-iam-004",
        "test_description": f"Active IAM user access keys are rotated at least every {max_age_days} days.",
        "risk_rating": 3,
        "test_procedures": [
            "Obtained a list of IAM users by calling the [list_users()](https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/iam/client/list_users.html) Boto3 method.",
            "Saved the list of users: iam/users.json.",
            "Performed the following for each IAM user:",
            "- Obtained the access key metadata by calling the [list_access_keys()](https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/iam/client/list_access_keys.html) Boto3 method.",
            "- Saved the access key metadata: iam/users/[user_name]/access_keys.json",
            "Inspected the 'AccessKeyMetadata' for each user to determine if they comply with the test attribute(s) below."
        ],
        "test_attributes": [
            f"'CREATE_DATE <= {max_age_days} days ago (for keys with an 'ACTIVE' status)."
        ],
        "table_headers": ["User", "Access Key ID", "Result", "Comments"],
        "remediation_url": "https://github.com/ajdehn/AWS-Audit-Playbook/tree/main/test_library/aws/aws-iam-004#remediation-guidance",        
    }

    test = create_test(tester, metadata)

    users = tester.read("iam/users.json")

    if not users:
        return test.fail("ERROR: Unable to retrieve required evidence (iam/users.json).")
    
    now = datetime.now(timezone.utc)

    for user in users.get("Users", []):
        user_name = user["UserName"]

        keys = tester.read(
            f"iam/users/{user_name}/access_keys.json"
        )

        for key in keys.get("AccessKeyMetadata", []):
            sample = Sample(
                sample_id={
                    "user_name": user_name,
                    "access_key_id": key["AccessKeyId"],
                }
            )

            if key["Status"] != "Active":
                sample.is_passing = True
                sample.comments = "N/A - key is inactive."
                test.samples.append(sample)
                continue

            create_date = key["CreateDate"]

            if isinstance(create_date, str):
                create_date = create_date.replace("Z", "+00:00")
                create_date = datetime.fromisoformat(create_date)

            actual_age_days = (now - create_date).days

            if actual_age_days <= max_age_days:
                sample.is_passing = True
            else:
                sample.comments = f"Key is {actual_age_days} days old."

            test.samples.append(sample)

    test.evaluate_samples(
        tester.exclusions,
        failure_message=f"IAM key(s) are active and over {max_age_days} days old."
    )

    return test