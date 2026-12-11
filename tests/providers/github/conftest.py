import pytest
from auditops.providers.github import GitHubTester, GitHubConfig


@pytest.fixture
def tester():
    tester = GitHubTester()
    tester.config = GitHubConfig()
    return tester