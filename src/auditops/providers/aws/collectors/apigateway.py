
def collect_apigateway_evidence(collector):
    for region in collector.config.in_scope_regions:
        apigateway_client = collector.session.client(
            "apigateway",
            region_name=region,
        )

        collect_apigateway_rest_apis(collector, apigateway_client, region)


def collect_apigateway_rest_apis(collector, apigateway_client, region):
    rest_apis = collector.collect(
        evidence_path=f"apigateway/{region}/rest_apis.json",
        client=apigateway_client,
        paginator_params={
            "method_name": "get_rest_apis",
            "pagination_key": "items",
        },
    )

    for api in rest_apis.get("items", []):
        collect_apigateway_stages(
            collector,
            apigateway_client,
            region,
            api,
        )


def collect_apigateway_stages(collector, apigateway_client, region, api):
    collector.collect(
        evidence_path=f"apigateway/{region}/{api['id']}/stages.json",
        client=apigateway_client,
        method="get_stages",
        method_kwargs={
            "restApiId": api["id"],
        },
    )