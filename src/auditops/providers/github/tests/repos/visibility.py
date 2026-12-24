from auditops.core.models import Sample
from auditops.core.utils import create_test


def check_repos_visibility(tester):
    metadata = {
        "test_id": "github-repo-001",
        "test_description": "Repositories in the GitHub organization are set to private.",
        "risk_rating": 0,
        "table_headers": ["Repository Name", "Conclusion", "Comments"],
        "test_procedures": [
            "Obtained a list of repositories by calling the "
            "[List organization repositories](https://docs.github.com/en/rest/repos/repos#list-organization-repositories) GitHub endpoint.",
            "Saved the list of repositories: orgs/repos.json.",
            "For each repository, inspected the 'private' property to determine whether the setting was set to 'true'."
        ],
        "test_attributes": [],
        "remediation_url": "https://github.com/ajdehn/AWS-Audit-Playbook/tree/main/test_library/github/github-repo-001#remediation-guidance"
    }

    test = create_test(tester, metadata)

    repos = tester.read("orgs/repos.json")

    for repo in repos:
        sample = Sample(sample_id={"repo_name": repo["name"]})
        if repo.get("private", True):
            sample.is_passing = True
        test.samples.append(sample)

    test.evaluate_samples(
        tester.exclusions, 
        sample_description="repositorie(s)"
    )

    return test