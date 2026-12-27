import pytest
from auditops.core.utils import create_test


@pytest.mark.parametrize(
    "total_population, num_exclusions, num_findings, is_passing, expected",
    [
        # Zero population
        (
            0, 0, 0, True,
            "N/A - There were no in-scope repositories in the population.",
        ),

        # One in-scope resource
        (
            1, 0, 0, True,
            "1 of 1 in-scope repository met the testing criteria.",
        ),
        (
            1, 0, 1, False,
            "1 of 1 in-scope repository did not meet the testing criteria.",
        ),

        # Multiple in-scope resources
        (
            5, 0, 0, True,
            "5 of 5 in-scope repositories met the testing criteria.",
        ),
        (
            5, 0, 2, False,
            "2 of 5 in-scope repositories did not meet the testing criteria.",
        ),

        # One exclusion
        (
            5, 1, 0, True,
            "4 of 4 in-scope repositories met the testing criteria. "
            "1 repository was excluded by management.",
        ),
        (
            5, 1, 1, False,
            "1 of 4 in-scope repositories did not meet the testing criteria. "
            "1 repository was excluded by management.",
        ),

        # Multiple exclusions
        (
            5, 2, 0, True,
            "3 of 3 in-scope repositories met the testing criteria. "
            "2 repositories were excluded by management.",
        ),
        (
            5, 2, 1, False,
            "1 of 3 in-scope repositories did not meet the testing criteria. "
            "2 repositories were excluded by management.",
        ),

        # Entire population excluded
        (
            1, 1, 0, True,
            "N/A - There were no in-scope repositories in the population. "
            "1 repository was excluded by management.",
        ),
        (
            5, 5, 0, True,
            "N/A - There were no in-scope repositories in the population. "
            "5 repositories were excluded by management.",
        ),
    ],
)
def test_set_test_comments(
    tester,
    total_population,
    num_exclusions,
    num_findings,
    is_passing,
    expected,
):
    metadata = {
        "test_id": "aws-dummy-001",
        "test_description": "Dummy Test 1.",
        "risk_rating": 3,
        "table_headers": ["Column 1", "Result", "Comments"],
        "test_procedures": ["Hello World."],
        "test_attributes": [],
    }

    test = create_test(tester, metadata)

    test.total_population = total_population
    test.num_exclusions = num_exclusions
    test.num_findings = num_findings
    test.is_passing = is_passing

    test.set_test_comments(
        sample_description="repositories",
        sample_description_singular="repository",
    )

    assert test.comments == expected



@pytest.mark.parametrize(
    "num_exclusions, sample_description, sample_description_singular, expected",
    [
        # Zero exclusions
        (
            0, "repositories", "repository",
            "Test result.",
        ),

        # One exclusion
        (
            1, "repositories", "repository",
            "Test result. 1 repository was excluded by management.",
        ),

        # Multiple exclusions
        (
            2, "repositories", "repository",
            "Test result. 2 repositories were excluded by management.",
        ),

        # Default singular description
        (
            1, "repositories", None,
            "Test result. 1 resource was excluded by management.",
        ),

        # Default singular description with multiple exclusions
        (
            2, "repositories", None,
            "Test result. 2 repositories were excluded by management.",
        ),
    ],
)
def test_set_exclusion_comment(
    tester,
    num_exclusions,
    sample_description,
    sample_description_singular,
    expected,
):
    metadata = {
        "test_id": "aws-dummy-001",
        "test_description": "Dummy Test 1.",
        "risk_rating": 3,
        "table_headers": ["Column 1", "Result", "Comments"],
        "test_procedures": ["Hello World."],
        "test_attributes": [],
    }

    test = create_test(tester, metadata)

    test.num_exclusions = num_exclusions
    test.comments = "Test result."

    test.set_exclusion_comment(
        sample_description=sample_description,
        sample_description_singular=sample_description_singular,
    )

    assert test.comments == expected
