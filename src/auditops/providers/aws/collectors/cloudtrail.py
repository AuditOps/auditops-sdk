# NOTE: Evidence collections for S3 object lock is maintained here because currently it is only used for 
# checking CloudTrail buckets. If that expands to other tests, consider moving that code to the S3 collector.

def collect_cloudtrail_evidence(collector):
    cloudtrail_client = collector.session.client("cloudtrail")

    trails = collector.collect(
        evidence_path="cloudtrail/trails.json",
        client=cloudtrail_client,
        method="describe_trails",
    )

    # Collect status and S3 bucket configuration for each trail.
    bucket_names = set()

    for trail in trails.get("trailList", []):
        collect_trail_status(collector, trail)

        bucket_name = trail.get("S3BucketName")

        if bucket_name and bucket_name not in bucket_names:
            collect_s3_object_lock(collector, bucket_name)
            bucket_names.add(bucket_name)


def collect_trail_status(collector, trail):
    trail_name = trail["Name"]
    home_region = trail["HomeRegion"]

    cloudtrail_client = collector.session.client(
        "cloudtrail",
        region_name=home_region,
    )

    collector.collect(
        evidence_path=f"cloudtrail/trails/{trail_name}/trail_status.json",
        client=cloudtrail_client,
        method="get_trail_status",
        method_kwargs={"Name": trail_name},
        ignore_codes=["TrailNotFoundException"],
    )


def collect_s3_object_lock(collector, bucket_name):
    region = get_s3_bucket_region(collector, bucket_name)

    if not region:
        return

    s3_client = collector.session.client(
        "s3",
        region_name=region,
    )

    collector.collect(
        evidence_path=f"s3/buckets/{bucket_name}/object_lock_config.json",
        client=s3_client,
        method="get_object_lock_configuration",
        method_kwargs={"Bucket": bucket_name},
        ignore_codes=["ObjectLockConfigurationNotFoundError"],
    )


def get_s3_bucket_region(collector, bucket_name):
    # NOTE: AccessDenied error will occur if CloudTrail logs are stored in a separate AWS account.

    s3_client = collector.session.client("s3")

    response = collector.collect(
        evidence_path=f"s3/buckets/{bucket_name}/location.json",
        client=s3_client,
        method="get_bucket_location",
        method_kwargs={"Bucket": bucket_name},
        ignore_codes=["AccessDenied"],
    )

    if not response:
        return None

    region = response.get("LocationConstraint")

    if region == "EU":
        return "eu-west-1"

    return region or "us-east-1"