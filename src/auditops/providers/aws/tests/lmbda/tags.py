from auditops.core.models import Sample
from auditops.core.utils import create_test, evaluate_tags


def check_lambda_tags(tester):
    if tester.config.lambda_required_tags is None:
        required_tags = tester.config.required_tags
    else:
        required_tags = tester.config.lambda_required_tags    

    metadata = {
        "test_id": "aws-lambda-001",
        "test_description": (
            "Lambda functions must have required tags applied and tag values must not be empty."
        ),
        "risk_rating": 0,
        "test_procedures": [
            "Performed the following for each in-scope region:",
            "- Obtained a list of Lambda functions by calling the [list_functions()](https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/lambda/client/list_functions.html) Boto3 method.",
            "- Saved the list of Lambda functions: lambda/[region_name]/functions.json.",
            "- Obtained the tags for each Lambda function by calling the [list_tags()](https://boto3.amazonaws.com/v1/documentation/api/latest/reference/services/lambda/client/list_tags.html) Boto3 method.",
            "- Saved the tags for each Lambda function: lambda/[region_name]/functions/[function_name]/tags.json.",
            f"- Inspected the tags for each Lambda function to determine whether the following required tag keys existed and contained non-empty values: {required_tags}."
        ],
        "test_attributes": [],
        "framework_refs": [
            "FedRamp (KSI-PIY-GIV)",
            "ACQ (B17)"
        ],
        "table_headers": ["Region", "Function Name", "Result", "Comments"],
    }

    test = create_test(tester, metadata)

    for region in tester.config.in_scope_regions:
        functions = tester.read(f"lambda/{region}/functions.json")

        if not functions:
            return test.fail(f"ERROR: Unable to retrieve required evidence (lambda/{region}/functions.json).")

        for fn in functions.get("Functions", []):
            function_name = fn["FunctionName"]

            sample = Sample(
                sample_id={
                    "region": region,
                    "function_name": function_name,
                }
            )

            tags_response = tester.read(
                f"lambda/{region}/functions/{function_name}/tags.json"
            )

            lambda_tags = tags_response.get("Tags", {})

            evaluate_tags(sample, required_tags, lambda_tags)

            test.samples.append(sample)

    test.evaluate_samples(
        tester.exclusions,
        failure_message="Lambda function(s) are missing required tags or have empty values."
    )
    
    return test