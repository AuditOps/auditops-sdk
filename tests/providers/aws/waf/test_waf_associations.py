
from auditops.providers.aws.tests.waf import check_waf_associations
from utils.evidence import load_evidence


def test_fail_missing_load_balancer_evidence(tester):
    load_evidence(
        tester,
        {},
        missing_required={"elbv2/us-east-1/load_balancers.json"},
    )

    result = check_waf_associations(tester)

    assert result.is_passing is False
    assert result.comments == (
        "ERROR: Unable to retrieve required evidence "
        "(elbv2/us-east-1/load_balancers.json)."
    )


def test_fail_missing_api_gateway_evidence(tester):
    example_evidence = {
        "elbv2/us-east-1/load_balancers.json": {"LoadBalancers": []}
    }

    load_evidence(
        tester,
        example_evidence,
        missing_required={"apigateway/us-east-1/rest_apis.json"},
    )

    result = check_waf_associations(tester)

    assert result.is_passing is False
    assert result.comments == (
        "ERROR: Unable to retrieve required evidence "
        "(apigateway/us-east-1/rest_apis.json)."
    )


def test_fail_missing_web_acl_evidence(tester):
    example_evidence = {
        "elbv2/us-east-1/load_balancers.json": {"LoadBalancers": []},
        "apigateway/us-east-1/rest_apis.json": {"items": []},
    }

    load_evidence(
        tester,
        example_evidence,
        missing_required={"wafv2/us-east-1/web_acls.json"},
    )

    result = check_waf_associations(tester)

    assert result.is_passing is False
    assert result.comments == (
        "ERROR: Unable to retrieve required evidence "
        "(wafv2/us-east-1/web_acls.json)."
    )


def test_fail_missing_web_acl_resource_evidence(tester):
    example_evidence = {
        "elbv2/us-east-1/load_balancers.json": {"LoadBalancers": []},
        "apigateway/us-east-1/rest_apis.json": {"items": []},
        "wafv2/us-east-1/web_acls.json": {
            "WebACLs": [
                {"Id": "web-acl-123"},
            ]
        },
    }

    load_evidence(
        tester,
        example_evidence,
        missing_required={
            "wafv2/us-east-1/web-acl-123/resources.json"
        },
    )

    result = check_waf_associations(tester)

    assert result.is_passing is False
    assert result.comments == (
        "ERROR: Unable to retrieve required evidence "
        "(wafv2/us-east-1/web-acl-123/resources.json)."
    )


def test_fail_missing_api_gateway_stage_evidence(tester):
    example_evidence = {
        "elbv2/us-east-1/load_balancers.json": {"LoadBalancers": []},
        "apigateway/us-east-1/rest_apis.json": {
            "items": [
                {"id": "api-123", "name": "example-api"},
            ]
        },
        "wafv2/us-east-1/web_acls.json": {"WebACLs": []},
    }

    load_evidence(
        tester,
        example_evidence,
        missing_required={
            "apigateway/us-east-1/api-123/stages.json"
        },
    )

    result = check_waf_associations(tester)

    assert result.is_passing is False
    assert result.comments == (
        "ERROR: Unable to retrieve required evidence "
        "(apigateway/us-east-1/api-123/stages.json)."
    )


def test_pass_application_load_balancer_with_waf(tester):
    example_evidence = {
        "elbv2/us-east-1/load_balancers.json": {
            "LoadBalancers": [
                {
                    "Type": "application",
                    "LoadBalancerName": "example-alb",
                    "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/example-alb/123",
                }
            ]
        },
        "apigateway/us-east-1/rest_apis.json": {"items": []},
        "wafv2/us-east-1/web_acls.json": {
            "WebACLs": [
                {"Id": "web-acl-123"},
            ]
        },
        "wafv2/us-east-1/web-acl-123/resources.json": {
            "ResourceArns": [
                "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/example-alb/123",
            ]
        },
    }

    load_evidence(tester, example_evidence)

    result = check_waf_associations(tester)

    assert result.is_passing is True
    assert len(result.samples) == 1

    sample = result.samples[0]
    assert sample.is_passing is True
    assert sample.sample_id == {
        "region": "us-east-1",
        "resource_type": "Application Load Balancer",
        "resource_id": "example-alb",
    }
    assert sample.comments == ""


def test_fail_application_load_balancer_without_waf(tester):
    example_evidence = {
        "elbv2/us-east-1/load_balancers.json": {
            "LoadBalancers": [
                {
                    "Type": "application",
                    "LoadBalancerName": "example-alb",
                    "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/example-alb/123",
                }
            ]
        },
        "apigateway/us-east-1/rest_apis.json": {"items": []},
        "wafv2/us-east-1/web_acls.json": {"WebACLs": []},
    }

    load_evidence(tester, example_evidence)

    result = check_waf_associations(tester)

    assert result.is_passing is False
    assert len(result.samples) == 1

    sample = result.samples[0]
    assert sample.is_passing is False
    assert sample.sample_id == {
        "region": "us-east-1",
        "resource_type": "Application Load Balancer",
        "resource_id": "example-alb",
    }
    assert sample.comments == (
        "Application Load Balancer does not have an associated WAF Web ACL."
    )


def test_pass_api_gateway_stage_with_waf(tester):
    example_evidence = {
        "elbv2/us-east-1/load_balancers.json": {"LoadBalancers": []},
        "apigateway/us-east-1/rest_apis.json": {
            "items": [
                {"id": "api-123", "name": "example-api"},
            ]
        },
        "apigateway/us-east-1/api-123/stages.json": {
            "item": [
                {
                    "stageName": "prod",
                    "webAclArn": "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/example/123",
                }
            ]
        },
        "wafv2/us-east-1/web_acls.json": {"WebACLs": []},
    }

    load_evidence(tester, example_evidence)

    result = check_waf_associations(tester)

    assert result.is_passing is True
    assert len(result.samples) == 1

    sample = result.samples[0]
    assert sample.is_passing is True
    assert sample.sample_id == {
        "region": "us-east-1",
        "resource_type": "API Gateway REST API",
        "resource_id": "example-api/prod",
    }
    assert sample.comments == ""


def test_fail_api_gateway_stage_without_waf(tester):
    example_evidence = {
        "elbv2/us-east-1/load_balancers.json": {"LoadBalancers": []},
        "apigateway/us-east-1/rest_apis.json": {
            "items": [
                {"id": "api-123", "name": "example-api"},
            ]
        },
        "apigateway/us-east-1/api-123/stages.json": {
            "item": [
                {"stageName": "prod"},
            ]
        },
        "wafv2/us-east-1/web_acls.json": {"WebACLs": []},
    }

    load_evidence(tester, example_evidence)

    result = check_waf_associations(tester)

    assert result.is_passing is False
    assert len(result.samples) == 1

    sample = result.samples[0]
    assert sample.is_passing is False
    assert sample.sample_id == {
        "region": "us-east-1",
        "resource_type": "API Gateway REST API",
        "resource_id": "example-api/prod",
    }
    assert sample.comments == (
        "API Gateway stage does not have an associated WAF Web ACL."
    )


def test_pass_multiple_resources_with_waf(tester):
    alb_arn = (
        "arn:aws:elasticloadbalancing:us-east-1:123456789012:"
        "loadbalancer/app/example-alb/123"
    )

    example_evidence = {
        "elbv2/us-east-1/load_balancers.json": {
            "LoadBalancers": [
                {
                    "Type": "application",
                    "LoadBalancerName": "example-alb",
                    "LoadBalancerArn": alb_arn,
                },
                {
                    "Type": "network",
                    "LoadBalancerName": "example-nlb",
                    "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/net/example-nlb/456",
                },
            ]
        },
        "apigateway/us-east-1/rest_apis.json": {
            "items": [
                {"id": "api-123", "name": "example-api"},
            ]
        },
        "apigateway/us-east-1/api-123/stages.json": {
            "item": [
                {
                    "stageName": "prod",
                    "webAclArn": "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/example/123",
                }
            ]
        },
        "wafv2/us-east-1/web_acls.json": {
            "WebACLs": [
                {"Id": "web-acl-123"},
            ]
        },
        "wafv2/us-east-1/web-acl-123/resources.json": {
            "ResourceArns": [alb_arn],
        },
    }

    load_evidence(tester, example_evidence)

    result = check_waf_associations(tester)

    assert result.is_passing is True
    assert len(result.samples) == 2

    assert result.samples[0].is_passing is True
    assert result.samples[0].sample_id["resource_id"] == "example-alb"

    assert result.samples[1].is_passing is True
    assert result.samples[1].sample_id["resource_id"] == "example-api/prod"


def test_fail_multiple_resources_with_mixed_results(tester):
    alb_arn = (
        "arn:aws:elasticloadbalancing:us-east-1:123456789012:"
        "loadbalancer/app/example-alb/123"
    )

    example_evidence = {
        "elbv2/us-east-1/load_balancers.json": {
            "LoadBalancers": [
                {
                    "Type": "application",
                    "LoadBalancerName": "example-alb",
                    "LoadBalancerArn": alb_arn,
                }
            ]
        },
        "apigateway/us-east-1/rest_apis.json": {
            "items": [
                {"id": "api-123", "name": "example-api"},
            ]
        },
        "apigateway/us-east-1/api-123/stages.json": {
            "item": [
                {
                    "stageName": "prod",
                    "webAclArn": "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/example/123",
                },
                {"stageName": "dev"},
            ]
        },
        "wafv2/us-east-1/web_acls.json": {
            "WebACLs": [
                {"Id": "web-acl-123"},
            ]
        },
        "wafv2/us-east-1/web-acl-123/resources.json": {
            "ResourceArns": [alb_arn],
        },
    }

    load_evidence(tester, example_evidence)

    result = check_waf_associations(tester)

    assert result.is_passing is False
    assert len(result.samples) == 3

    assert result.samples[0].is_passing is True
    assert result.samples[1].is_passing is True
    assert result.samples[2].is_passing is False
    assert result.samples[2].sample_id["resource_id"] == "example-api/dev"
    assert result.samples[2].comments == (
        "API Gateway stage does not have an associated WAF Web ACL."
    )

    assert result.comments == (
        "Exceptions Noted. 1 of 3 resource(s) do not have an associated WAF Web ACL."
    )


def test_pass_multiple_regions(tester):
    tester.config.in_scope_regions = ["us-east-1", "us-west-2"]

    example_evidence = {
        "elbv2/us-east-1/load_balancers.json": {"LoadBalancers": []},
        "apigateway/us-east-1/rest_apis.json": {"items": []},
        "wafv2/us-east-1/web_acls.json": {"WebACLs": []},
        "elbv2/us-west-2/load_balancers.json": {
            "LoadBalancers": [
                {
                    "Type": "application",
                    "LoadBalancerName": "example-alb",
                    "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/example-alb/123",
                }
            ]
        },
        "apigateway/us-west-2/rest_apis.json": {"items": []},
        "wafv2/us-west-2/web_acls.json": {
            "WebACLs": [
                {"Id": "web-acl-456"},
            ]
        },
        "wafv2/us-west-2/web-acl-456/resources.json": {
            "ResourceArns": [
                "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/example-alb/123",
            ]
        },
    }

    load_evidence(tester, example_evidence)

    result = check_waf_associations(tester)

    assert result.is_passing is True
    assert len(result.samples) == 1
    assert result.samples[0].sample_id["region"] == "us-west-2"
    assert result.samples[0].is_passing is True

    tester.config.in_scope_regions = ["us-east-1"]


def test_fail_multiple_regions_with_mixed_results(tester):
    tester.config.in_scope_regions = ["us-east-1", "us-west-2"]

    example_evidence = {
        "elbv2/us-east-1/load_balancers.json": {
            "LoadBalancers": [
                {
                    "Type": "application",
                    "LoadBalancerName": "example-alb",
                    "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/example-alb/123",
                }
            ]
        },
        "apigateway/us-east-1/rest_apis.json": {"items": []},
        "wafv2/us-east-1/web_acls.json": {
            "WebACLs": [
                {"Id": "web-acl-123"},
            ]
        },
        "wafv2/us-east-1/web-acl-123/resources.json": {
            "ResourceArns": [
                "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/example-alb/123",
            ]
        },
        "elbv2/us-west-2/load_balancers.json": {
            "LoadBalancers": [
                {
                    "Type": "application",
                    "LoadBalancerName": "example-alb",
                    "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-west-2:123456789012:loadbalancer/app/example-alb/456",
                }
            ]
        },
        "apigateway/us-west-2/rest_apis.json": {"items": []},
        "wafv2/us-west-2/web_acls.json": {"WebACLs": []},
    }

    load_evidence(tester, example_evidence)

    result = check_waf_associations(tester)

    assert result.is_passing is False
    assert len(result.samples) == 2

    assert result.samples[0].is_passing is True
    assert result.samples[0].sample_id["region"] == "us-east-1"

    assert result.samples[1].is_passing is False
    assert result.samples[1].sample_id["region"] == "us-west-2"

    assert result.comments == (
        "Exceptions Noted. 1 of 2 resource(s) do not have an associated WAF Web ACL."
    )

    tester.config.in_scope_regions = ["us-east-1"]