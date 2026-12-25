"""
SecureLoop — GitLab API Wrapper

Provides a clean interface to the GitLab API for SecureLoop agents.
Handles merge request creation, issue updates, file reading, reviewer assignment,
and comment posting.

Requires:
    pip install python-gitlab

Environment Variables:
    GITLAB_URL: GitLab instance URL (default: https://gitlab.com)
    GITLAB_TOKEN: Personal access token with 'api' scope
    GITLAB_PROJECT_ID: Target project ID
"""

import os
import logging
from typing import Optional

import gitlab
from gitlab.v4.objects import (
    Project,
    ProjectMergeRequest,
    ProjectIssue,
)

from tools.context import parse_codeowners

logger = logging.getLogger("secureloop.gitlab_api")


class GitLabClient:
    """Wrapper around python-gitlab for SecureLoop operations."""

    def __init__(
        self,
        url: Optional[str] = None,
        token: Optional[str] = None,
        project_id: Optional[int] = None,
    ):
        self.url = url or os.environ.get("GITLAB_URL", "https://gitlab.com")
        self.token = token or os.environ.get("GITLAB_TOKEN")
        self.project_id = project_id or int(
            os.environ.get("GITLAB_PROJECT_ID", "0")
        )

        if not self.token:
            raise ValueError(
                "GITLAB_TOKEN is required. Set it as an environment variable "
                "or pass it to the constructor."
            )

        self.gl = gitlab.Gitlab(self.url, private_token=self.token)
        self.gl.auth()
        self.project: Project = self.gl.projects.get(self.project_id)
        logger.info(
            "Connected to GitLab project: %s (ID: %d)",
            self.project.name,
            self.project_id,
        )

    # ──────────────────────────────────────────────
    # File Operations
    # ──────────────────────────────────────────────

    def read_file(self, file_path: str, ref: str = "main") -> str:
        """Read a file from the repository.

        Args:
            file_path: Path to the file relative to repo root.
            ref: Branch or commit SHA to read from.

        Returns:
            File content as a string, or "" if the file does not exist.

        Raises:
            gitlab.exceptions.GitlabGetError: For any error other than a missing
                file, such as no permission.
        """
        try:
            f = self.project.files.get(file_path=file_path, ref=ref)
            return f.decode().decode("utf-8")
        except gitlab.exceptions.GitlabGetError as e:
            if e.response_code != 404:
                raise
            logger.warning("File not found: %s (ref: %s)", file_path, ref)
            return ""

    def list_files(self, path: str = "", ref: str = "main") -> list[dict]:
        """List files in a directory.

        Args:
            path: Directory path relative to repo root.
            ref: Branch or commit SHA.

        Returns:
            List of file/directory entries.
        """
        items = self.project.repository_tree(path=path, ref=ref, all=True)
        return [{"name": i["name"], "type": i["type"], "path": i["path"]} for i in items]

    def get_codeowners(self, ref: str = "main") -> list[str]:
        """Read CODEOWNERS file and return a list of owners.

        Args:
            ref: Branch or commit SHA.

        Returns:
            List of owner handles (e.g., ['@security-team', '@user']).
        """
        content = self.read_file("CODEOWNERS", ref=ref)
        if not content:
            content = self.read_file(".gitlab/CODEOWNERS", ref=ref)
        return parse_codeowners(content)

    # ──────────────────────────────────────────────
    # Branch Operations
    # ──────────────────────────────────────────────

    def create_branch(self, branch_name: str, ref: str = "main") -> None:
        """Create a new branch.

        Args:
            branch_name: Name of the branch to create.
            ref: Source branch or commit SHA.
        """
        self.project.branches.create({"branch": branch_name, "ref": ref})
        logger.info("Created branch: %s from %s", branch_name, ref)

    def commit_files(
        self,
        branch_name: str,
        commit_message: str,
        actions: list[dict],
    ) -> dict:
        """Create a commit with multiple file changes.

        Args:
            branch_name: Target branch.
            commit_message: Commit message.
            actions: List of file actions, each with:
                - action: 'create', 'update', or 'delete'
                - file_path: Path to the file
                - content: File content (for create/update)

        Returns:
            Commit data dict.
        """
        commit_data = {
            "branch": branch_name,
            "commit_message": commit_message,
            "actions": actions,
        }
        commit = self.project.commits.create(commit_data)
        logger.info("Created commit %s on %s", commit.id, branch_name)
        return {"id": commit.id, "message": commit.message}

    # ──────────────────────────────────────────────
    # Merge Request Operations
    # ──────────────────────────────────────────────

    def create_merge_request(
        self,
        source_branch: str,
        title: str,
        description: str,
        target_branch: str = "main",
        labels: Optional[list[str]] = None,
        reviewers: Optional[list[str]] = None,
        remove_source_branch: bool = True,
    ) -> dict:
        """Create a merge request.

        Args:
            source_branch: Branch with the fix.
            title: MR title.
            description: MR description (rendered from template).
            target_branch: Branch to merge into.
            labels: List of labels to apply.
            reviewers: List of reviewer usernames.
            remove_source_branch: Whether to remove source branch after merge.

        Returns:
            Dict with merge request details.
        """
        mr_data = {
            "source_branch": source_branch,
            "target_branch": target_branch,
            "title": title,
            "description": description,
            "remove_source_branch": remove_source_branch,
        }

        if labels:
            mr_data["labels"] = ",".join(labels)

        mr: ProjectMergeRequest = self.project.mergerequests.create(mr_data)
        logger.info("Created MR !%d: %s", mr.iid, title)

        # Assign reviewers if provided
        if reviewers:
            reviewer_ids = self._resolve_user_ids(reviewers)
            if reviewer_ids:
                mr.reviewer_ids = reviewer_ids
                mr.save()

        return {
            "iid": mr.iid,
            "url": mr.web_url,
            "title": mr.title,
            "state": mr.state,
        }

    def post_mr_comment(self, mr_iid: int, body: str) -> None:
        """Post a comment on a merge request.

        Args:
            mr_iid: Merge request internal ID.
            body: Comment body (supports Markdown).
        """
        mr = self.project.mergerequests.get(mr_iid)
        mr.notes.create({"body": body})
        logger.info("Posted comment on MR !%d", mr_iid)

    # ──────────────────────────────────────────────
    # Issue Operations
    # ──────────────────────────────────────────────

    def post_issue_comment(self, issue_iid: int, body: str) -> None:
        """Post a comment on an issue.

        Args:
            issue_iid: Issue internal ID.
            body: Comment body (supports Markdown).
        """
        issue = self.project.issues.get(issue_iid)
        issue.notes.create({"body": body})
        logger.info("Posted comment on issue #%d", issue_iid)

    def update_issue_labels(
        self, issue_iid: int, add_labels: list[str]
    ) -> None:
        """Add labels to an issue.

        Args:
            issue_iid: Issue internal ID.
            add_labels: Labels to add.
        """
        issue: ProjectIssue = self.project.issues.get(issue_iid)
        current_labels = issue.labels or []
        issue.labels = list(set(current_labels + add_labels))
        issue.save()
        logger.info("Updated labels on issue #%d", issue_iid)

    # ──────────────────────────────────────────────
    # Security Findings
    # ──────────────────────────────────────────────
    # python-gitlab has no object for vulnerabilities, so these call the
    # GitLab REST endpoints directly.

    def get_vulnerability(self, vulnerability_id: int) -> dict:
        """Get details about a vulnerability finding.

        Args:
            vulnerability_id: The vulnerability ID.

        Returns:
            Vulnerability data dict.
        """
        vuln = self.gl.http_get(f"/vulnerabilities/{vulnerability_id}")
        return {
            key: vuln.get(key)
            for key in ("id", "title", "severity", "state", "description")
        }

    def dismiss_vulnerability(
        self, vulnerability_id: int, reason: str
    ) -> None:
        """Dismiss a vulnerability finding.

        GitLab's REST endpoint takes no comment, so the reason is only logged
        here. Post it on the issue with post_issue_comment to keep it in GitLab.

        Args:
            vulnerability_id: The vulnerability ID.
            reason: Dismissal reason.
        """
        try:
            self.gl.http_post(f"/vulnerabilities/{vulnerability_id}/dismiss")
        except gitlab.exceptions.GitlabHttpError as e:
            if e.response_code != 304:  # 304: it was already dismissed
                raise
        logger.info("Dismissed vulnerability %d: %s", vulnerability_id, reason)

    # ──────────────────────────────────────────────
    # Internal Helpers
    # ──────────────────────────────────────────────

    def _resolve_user_ids(self, usernames: list[str]) -> list[int]:
        """Resolve usernames/handles to GitLab user IDs.

        Args:
            usernames: List of usernames (with or without '@' prefix).

        Returns:
            List of integer user IDs.
        """
        user_ids = []
        for username in usernames:
            clean = username.lstrip("@")
            try:
                users = self.gl.users.list(username=clean)
                if users:
                    user_ids.append(users[0].id)
                else:
                    logger.warning("User not found: %s", clean)
            except gitlab.exceptions.GitlabError as e:
                logger.warning("Failed to resolve user %s: %s", clean, e)
        return user_ids
