from concurrent.futures import ThreadPoolExecutor
from botocore.config import Config


def collect_lambda_evidence(collector):
    # Configure AWS retries.
    throttling_config = Config(
        retries={
            "mode": "adaptive",
            "max_attempts": 5,
        }
    )

    # Number of concurrent tag collection requests.
    max_workers = 5

    for region in collector.config.in_scope_regions:
        lambda_client = collector.session.client(
            "lambda",
            region_name=region,
            config=throttling_config,
        )

        functions = collector.collect(
            evidence_path=f"lambda/{region}/functions.json",
            client=lambda_client,
            paginator_params={
                "method_name": "list_functions",
                "pagination_key": "Functions",
            },
        )

        def collect_function_tags(function):
            function_name = function["FunctionName"]

            collector.collect(
                f"lambda/{region}/functions/{function_name}/tags.json",
                lambda_client,
                method="list_tags",
                method_kwargs={
                    "Resource": function["FunctionArn"],
                },
            )

        # Collect function tags concurrently.
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            list(executor.map(
                collect_function_tags,
                functions.get("Functions", []),
            ))