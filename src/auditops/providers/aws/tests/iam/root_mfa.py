from auditops.core.utils import create_test


def check_iam_root_mfa(tester):
    metadata = {
        "test_id": "aws-iam-002",
        "test_description": "Root account has MFA enabled.",
        "risk_rating": 3,
        "test_procedures": [
            "Obtained the AWS account summary by calling the [get_account_summary()](https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/iam/client/get_account_summary.html) Boto3 method.",
            "Saved the account summary: iam/account_summary.json",
            "Inspected the account summary to determine if the root account has a password (AccountPasswordPresent: 1)",
            "If the root account has a password, inspected 'AccountMFAEnabled' to determine if MFA is enabled (AccountMFAEnabled: 1)."
        ],
        "test_attributes": [],
        "remediation_url": "https://github.com/ajdehn/AWS-Audit-Playbook/tree/main/test_library/aws/aws-iam-002#remediation-guidance",
    }

    test = create_test(tester, metadata, sample_based_test=False)

    summary = tester.read("iam/account_summary.json")
    
    if not summary:
        return test.fail("ERROR: Unable to retrieve required evidence (iam/account_summary.json).")

    root_password_present = summary.get("SummaryMap", {}).get("AccountPasswordPresent", 1)
    if root_password_present != 1:
        test.comments = "Not applicable. Root account does not have a password."
        return test

    mfa_enabled = summary.get("SummaryMap", {}).get("AccountMFAEnabled", 0)

    if mfa_enabled != 1:
        return test.fail("Exceptions Noted. Root account does not have MFA enabled.")

    return test