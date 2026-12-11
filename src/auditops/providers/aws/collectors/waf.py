
def collect_waf_evidence(collector):
    for region in collector.config.in_scope_regions:
        wafv2_client = collector.session.client(
            "wafv2",
            region_name=region,
        )
        collect_wafv2_web_acls(collector, wafv2_client, region)

def collect_wafv2_web_acls(collector, wafv2_client, region):
    web_acls = collector.collect(
        evidence_path=f"wafv2/{region}/web_acls.json",
        client=wafv2_client,
        method="list_web_acls",
        method_kwargs={
            "Scope": "REGIONAL",
        },
    )

    for web_acl in web_acls.get("WebACLs", []):
        collect_wafv2_resources(collector, wafv2_client, region, web_acl)


def collect_wafv2_resources(collector, wafv2_client, region, web_acl):
    collector.collect(
        evidence_path=f"wafv2/{region}/{web_acl['Id']}/resources.json",
        client=wafv2_client,
        method="list_resources_for_web_acl",
        method_kwargs={
            "WebACLArn": web_acl["ARN"],
            "ResourceType": "APPLICATION_LOAD_BALANCER",
        },
    )