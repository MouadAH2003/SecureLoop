"""Tests for the Context Collector's lookups (tools/context.py)."""

import pytest

from tools.context import find_related_tests, parse_codeowners


class TestFindRelatedTests:
    @pytest.mark.parametrize(
        "test_path",
        [
            "tests/test_users.js",
            "src/api/users_test.js",
            "src/api/users.test.js",
            "spec/users.spec.js",
        ],
    )
    def test_finds_each_naming_pattern(self, test_path):
        tree = ["src/api/users.js", test_path, "tests/test_products.js"]
        assert find_related_tests("src/api/users.js", tree) == [test_path]

    def test_works_for_python(self):
        tree = ["src/auth.py", "tests/test_auth.py", "tests/test_utils.py"]
        assert find_related_tests("src/auth.py", tree) == ["tests/test_auth.py"]

    def test_does_not_match_longer_names(self):
        """user.js is not covered by the tests of users.js."""
        tree = ["tests/test_users.js", "tests/test_user_roles.js"]
        assert find_related_tests("src/user.js", tree) == []

    def test_does_not_match_other_languages(self):
        assert find_related_tests("src/users.js", ["tests/test_users.py"]) == []


class TestParseCodeowners:
    def test_lists_unique_owners_in_order(self):
        content = "* @zoe\nsrc/api/ @api-team @zoe\ndocs/ docs@example.com"
        assert parse_codeowners(content) == ["@api-team", "@zoe", "docs@example.com"]

    def test_ignores_comments(self):
        content = "# ask @nobody\n* @owner # not @someone-else"
        assert parse_codeowners(content) == ["@owner"]

    def test_reads_gitlab_sections(self):
        """A section header may hold spaces and default owners."""
        content = "[Database Team][2] @dba\nmigrations/\n^[Docs]\ndocs/ @group/writers"
        assert parse_codeowners(content) == ["@dba", "@group/writers"]

    def test_empty_file(self):
        assert parse_codeowners("") == []
