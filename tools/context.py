"""
SecureLoop — Repository Context Helpers

Deterministic lookups for the Context Collector step: which tests belong to a
source file, and who owns the code according to CODEOWNERS.
"""

from pathlib import PurePosixPath


def find_related_tests(file_path: str, file_tree: list[str]) -> list[str]:
    """Find the test files that belong to a source file.

    Matches the usual naming patterns for the same file extension:
    test_<name>, <name>_test, <name>.test and <name>.spec.

    Args:
        file_path: Path of the source file (e.g., 'src/api/users.js').
        file_tree: All file paths in the repository.

    Returns:
        Matching test paths, in the order they appear in file_tree.
    """
    source = PurePosixPath(file_path)
    names = {
        f"test_{source.stem}{source.suffix}",
        f"{source.stem}_test{source.suffix}",
        f"{source.stem}.test{source.suffix}",
        f"{source.stem}.spec{source.suffix}",
    }
    return [path for path in file_tree if PurePosixPath(path).name in names]


def parse_codeowners(content: str) -> list[str]:
    """List every owner named in a CODEOWNERS file.

    Owners are users and groups ('@name', '@group/team') or email addresses.
    Comments and GitLab section headers ('[Database Team]') are not owners.

    Args:
        content: Raw content of a CODEOWNERS file.

    Returns:
        Sorted list of unique owners.
    """
    owners = set()
    for line in content.splitlines():
        line = line.split(" #", 1)[0].strip()
        if not line or line.startswith("#"):
            continue
        # The first token is the path pattern (or the start of a section header).
        owners.update(token for token in line.split()[1:] if "@" in token)
    return sorted(owners)
