from datetime import datetime, timezone
from auditops.core.models import Test, Sample
from auditops.core.exclusions import ExclusionManager
from .aws_config import AWSConfig

# Import test logic
from .tests.iam import (check_iam_root_access_key, check_iam_root_mfa, 
    check_iam_user_mfa, check_iam_user_access_key_age, check_iam_password_policy)
from .tests.rds import (check_rds_encryption, check_rds_auto_minor_version_upgrade, check_rds_backup_retention, 
    check_rds_deletion_protection, check_rds_encryption, check_rds_public_access, check_rds_tags)
from .tests.cloudtrail import (check_cloudtrail_multi_region)
from .tests.guardduty import (check_guardduty_enabled)
from .tests.ebs import (check_ebs_default_encryption, check_ebs_volume_encryption, check_ebs_volume_tags)
from .tests.ec2 import (check_ec2_instance_tags, check_ec2_security_group_tags)
from .tests.s3 import (check_s3_encryption, check_s3_public_access, check_s3_secure_transport, check_s3_tags)
from .tests.inspector import (check_inspector_enabled, check_inspector_findings)
# NOTE: Named this 'lmbda' to avoid conflicts with python 'lambda' functionality.
from .tests.lmbda import (check_lambda_tags)
from .tests.waf import (check_waf_associations)


class AWSTester:
    def __init__(self):
        self.reader = None
        self.config = None
        self.exclusions = None
        self.audit_folder = None
        self.summary_mode = None

    AWS_TESTS = [
        # IAM
        check_iam_root_access_key,
        check_iam_root_mfa,
        check_iam_user_mfa,
        check_iam_user_access_key_age,
        check_iam_password_policy,

        # S3
        check_s3_encryption,
        check_s3_public_access,
        check_s3_secure_transport,
        check_s3_tags,

        # EC2
        check_ec2_instance_tags,
        check_ec2_security_group_tags,

        # EBS
        check_ebs_default_encryption,
        check_ebs_volume_encryption,
        check_ebs_volume_tags,

        # Inspector
        check_inspector_enabled,
        check_inspector_findings,

        # RDS
        check_rds_encryption,
        check_rds_auto_minor_version_upgrade,
        check_rds_backup_retention,
        check_rds_deletion_protection,
        check_rds_public_access,
        check_rds_tags,

        # CloudTrail
        check_cloudtrail_multi_region,

        # GuardDuty
        check_guardduty_enabled,

        # Lambda
        check_lambda_tags,

        # WAFv2
        check_waf_associations,
    ]

    def get_scope(self):
        aws_account_id = self.read("account/account_identity.json")["Account"]
        if self.summary_mode:
            # Anonymize AWS Account ID when in summary_mode.
            aws_account_id = "*" + aws_account_id[-4:]
        return [
            f"AWS Account ID: {aws_account_id}",
            f"In-Scope Regions: {self.config.in_scope_regions}",
        ]


    def run_tests(self, audit):
        self.reader = audit.reader
        self.config = audit.config
        self.exclusions = audit.exclusions
        self.audit_folder = audit.audit_folder
        self.summary_mode = audit.summary_mode

        all_tests = []
        
        for test in self.AWS_TESTS:
            all_tests.append(test(self))
        
        return all_tests


    def read(self, relative_path, optional=False):
        return self.reader.read_json(f"{self.audit_folder}/audit_evidence/{relative_path}", optional=optional)