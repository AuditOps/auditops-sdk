
from dataclasses import dataclass


@dataclass
class GitHubConfig:
    """
    Configuration options used by GitHubCollector and GitHubTester.

    out_of_scope_repos: Defines the repositories that are excluded from the audit scope.
        Limits evidence collection and testing to the specified repositories.
        NOTE: If variable is set to "None", all repos are in-scope.

    REMINDER: This configuration should be reviewed regularly to ensure
    scope changes are appropriately reflected. New repos will automatically be added to the scope.
    """

    out_of_scope_repos: list[str] | None = None

    @property
    def out_of_scope_repos_set(self) -> set[str]:
        if self.out_of_scope_repos is None:
            return set()

        return set(self.out_of_scope_repos)