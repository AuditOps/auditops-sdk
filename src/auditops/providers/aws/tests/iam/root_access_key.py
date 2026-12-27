from auditops.core.utils import create_test


def check_iam_root_access_key(tester):
    metadata = {
        "test_id": "aws-iam-001",
        "test_description": "Root account does not have any active access keys.",
        "risk_rating": 3,
        "test_procedures": [
            "Obtained the AWS account summary by calling the [get_account_summary()](https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/iam/client/get_account_summary.html) Boto3 method.",
            "Saved the account summary: iam/account_summary.json.",
            "Inspected the account summary to determine if 'AccountAccessKeysPresent' is set to 0."
        ],
        "test_attributes": [],
        "remediation_url": "https://github.com/ajdehn/AWS-Audit-Playbook/tree/main/test_library/aws/aws-iam-001#remediation-guidance",
    }

    test = create_test(tester, metadata, sample_based_test=False)

    summary = tester.read("iam/account_summary.json")

    if not summary:
        return test.fail("ERROR: Unable to retrieve required evidence (iam/account_summary.json).")

    root_keys = summary.get("SummaryMap", {}).get("AccountAccessKeysPresent", 0)

    if root_keys == 0:
        test.is_passing = True
    else:
        return test.fail(f"Exception Noted. Root account has {root_keys} active access key(s).")

    return test