
from auditops.core.models import Sample
from auditops.core.utils import create_test


def check_waf_associations(tester):
    metadata = {
        "test_id": "aws-waf-001",
        "test_description": "AWS WAF is associated with all in-scope Application Load Balancers and API Gateway stages.",
        "risk_rating": 3,
        "test_procedures": [
            "Performed the following for each in-scope region:",
            "- Obtained a list of load balancers by calling the [describe_load_balancers()](https://docs.aws.amazon.com/boto3/latest/reference/services/elbv2/client/describe_load_balancers.html) Boto3 method.",
            "- Saved the list of load balancers: elbv2/[region_name]/load_balancers.json.",
            "- Obtained a list of API Gateway REST APIs by calling the [get_rest_apis()](https://docs.aws.amazon.com/boto3/latest/reference/services/apigateway/client/get_rest_apis.html) Boto3 method.",
            "- Saved the list of API Gateway REST APIs: apigateway/[region_name]/rest_apis.json.",
            "- For each REST API, obtained a list of associated stages by calling the [get_stages()](https://docs.aws.amazon.com/boto3/latest/reference/services/apigateway/client/get_stages.html) Boto3 method.",
            "- Saved the list of API Gateway stages: apigateway/[region_name]/[api_id]/stages.json.",
            "- Obtained a list of regional WAF Web ACLs by calling the [list_web_acls()](https://docs.aws.amazon.com/boto3/latest/reference/services/wafv2/client/list_web_acls.html) Boto3 method.",
            "- Saved the list of WAF Web ACLs: wafv2/[region_name]/web_acls.json.",
            "- For each Web ACL, obtained a list of associated resources by calling the [list_resources_for_web_acl()](https://docs.aws.amazon.com/boto3/latest/reference/services/wafv2/client/list_resources_for_web_acl.html) Boto3 method.",
            "- Saved the list of associated resources: wafv2/[region_name]/[web_acl_id]/resources.json.",
            "- Inspected the load balancer ARNs and API Gateway stage `webAclArn` properties to determine whether each Application Load Balancer and API Gateway stage has an associated WAF Web ACL."
        ],
        "test_attributes": [],
        "table_headers": [
            "Region",
            "Resource Type",
            "Resource",
            "Result",
            "Comments",
        ],
    }

    test = create_test(tester, metadata)

    for region in tester.config.in_scope_regions:

        load_balancers = tester.read(f"elbv2/{region}/load_balancers.json")

        if load_balancers is None:
            return test.fail(f"ERROR: Unable to retrieve required evidence (elbv2/{region}/load_balancers.json).")

        rest_apis = tester.read(f"apigateway/{region}/rest_apis.json")

        if rest_apis is None:
            return test.fail(f"ERROR: Unable to retrieve required evidence (apigateway/{region}/rest_apis.json).")

        web_acls = tester.read(f"wafv2/{region}/web_acls.json")

        if web_acls is None:
            return test.fail(f"ERROR: Unable to retrieve required evidence (wafv2/{region}/web_acls.json).")

        associated_resources = set()

        for web_acl in web_acls.get("WebACLs", []):
            resources = tester.read(
                f"wafv2/{region}/{web_acl['Id']}/resources.json",
            )

            if resources is None:
                return test.fail(
                    f"ERROR: Unable to retrieve required evidence (wafv2/{region}/{web_acl['Id']}/resources.json)."
                )

            associated_resources.update(
                resources.get("ResourceArns", [])
            )

        # Application Load Balancers
        for load_balancer in load_balancers.get("LoadBalancers", []):
            if load_balancer.get("Type") != "application":
                continue

            arn = load_balancer["LoadBalancerArn"]

            sample = Sample(
                sample_id={
                    "region": region,
                    "resource_type": "Application Load Balancer",
                    "resource_id": load_balancer["LoadBalancerName"],
                }
            )

            if arn in associated_resources:
                sample.is_passing = True
            else:
                sample.is_passing = False
                sample.comments = "Application Load Balancer does not have an associated WAF Web ACL."

            test.samples.append(sample)

        # API Gateway REST API stages
        for api in rest_apis.get("items", []):
            stages = tester.read(
                f"apigateway/{region}/{api['id']}/stages.json",
            )

            if stages is None:
                return test.fail(
                    f"ERROR: Unable to retrieve required evidence (apigateway/{region}/{api['id']}/stages.json)."
                )

            for stage in stages.get("item", []):

                associated = bool(stage.get("webAclArn"))

                sample = Sample(
                    sample_id={
                        "region": region,
                        "resource_type": "API Gateway REST API",
                        "resource_id": f"{api['name']}/{stage['stageName']}",
                    }
                )

                if associated:
                    sample.is_passing = True
                else:
                    sample.is_passing = False
                    sample.comments = "API Gateway stage does not have an associated WAF Web ACL."

                test.samples.append(sample)

    test.evaluate_samples(
        tester.exclusions,
        failure_message="resource(s) do not have an associated WAF Web ACL."
    )

    return test