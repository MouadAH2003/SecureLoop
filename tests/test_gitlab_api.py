"""
Tests for tools/gitlab_api.py.

These run the real python-gitlab client against a small HTTP server on this
machine, so they check the requests that SecureLoop sends. They don't show how
a live GitLab project would react.
"""

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import gitlab
import pytest

from tools.gitlab_api import GitLabClient

PROJECT = "/api/v4/projects/7"


class FakeGitLab(HTTPServer):
    """Answers with the prepared (method, path) responses and keeps every request."""

    def __init__(self):
        super().__init__(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server_port}"
        self.requests = []
        self.responses = {
            ("GET", "/api/v4/user"): (200, {"id": 1, "username": "bot", "web_url": f"{self.url}/bot"}),
            ("GET", PROJECT): (200, {"id": 7, "name": "demo"}),
        }

    def add(self, method, path, body, status=200):
        self.responses[method, path] = (status, body)

    def add_file(self, name, content):
        encoded = base64.b64encode(content.encode()).decode()
        self.add("GET", f"{PROJECT}/repository/files/{name}", {"file_path": name, "content": encoded})

    def sent(self, method, path):
        """Bodies of the requests made to one endpoint."""
        return [body for m, p, body in self.requests if (m, p) == (method, path)]


class Handler(BaseHTTPRequestHandler):
    def answer(self):
        path = self.path.split("?")[0]
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or "null")
        self.server.requests.append((self.command, path, body))

        # Lists can depend on the query, so look for the full path first.
        responses = self.server.responses
        status, answer = (
            responses.get((self.command, self.path))
            or responses.get((self.command, path))
            or (404, {"message": "404 Not found"})
        )
        payload = b"" if status == 304 else json.dumps(answer).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = do_PUT = answer

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    server = FakeGitLab()
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    yield server
    server.shutdown()
    thread.join()
    server.server_close()


@pytest.fixture
def client(server):
    return GitLabClient(url=server.url, token="test-token", project_id=7)


def test_needs_a_token(monkeypatch):
    monkeypatch.delenv("GITLAB_TOKEN", raising=False)
    with pytest.raises(ValueError, match="GITLAB_TOKEN"):
        GitLabClient(project_id=7)


def test_reads_settings_from_the_environment(server, monkeypatch):
    monkeypatch.setenv("GITLAB_URL", server.url)
    monkeypatch.setenv("GITLAB_TOKEN", "test-token")
    monkeypatch.setenv("GITLAB_PROJECT_ID", "7")
    assert GitLabClient().project.name == "demo"


class TestFiles:
    def test_reads_a_file(self, server, client):
        server.add_file("app.js", "const é = 1;\n")
        assert client.read_file("app.js") == "const é = 1;\n"

    def test_missing_file_is_empty(self, client):
        assert client.read_file("nope.js") == ""

    def test_other_errors_are_not_hidden(self, server, client):
        server.add("GET", f"{PROJECT}/repository/files/app.js", {"message": "403 Forbidden"}, status=403)
        with pytest.raises(gitlab.exceptions.GitlabGetError):
            client.read_file("app.js")

    def test_lists_files(self, server, client):
        entry = {"id": "a1", "name": "app.js", "type": "blob", "path": "src/app.js", "mode": "100644"}
        server.add("GET", f"{PROJECT}/repository/tree", [entry])
        assert client.list_files("src") == [{"name": "app.js", "type": "blob", "path": "src/app.js"}]

    def test_reads_codeowners(self, server, client):
        server.add_file("CODEOWNERS", "* @alice")
        assert client.get_codeowners() == ["@alice"]

    def test_falls_back_to_the_gitlab_folder(self, server, client):
        server.add_file(".gitlab%2FCODEOWNERS", "* @bob")
        assert client.get_codeowners() == ["@bob"]


def test_creates_a_branch_and_a_commit(server, client):
    server.add("POST", f"{PROJECT}/repository/branches", {"name": "fix"}, status=201)
    server.add("POST", f"{PROJECT}/repository/commits", {"id": "abc", "message": "fix(security): x"}, status=201)
    actions = [{"action": "update", "file_path": "app.js", "content": "safe"}]

    client.create_branch("fix")
    commit = client.commit_files("fix", "fix(security): x", actions)

    assert commit == {"id": "abc", "message": "fix(security): x"}
    assert server.sent("POST", f"{PROJECT}/repository/branches") == [{"branch": "fix", "ref": "main"}]
    assert server.sent("POST", f"{PROJECT}/repository/commits") == [
        {"branch": "fix", "commit_message": "fix(security): x", "actions": actions}
    ]


class TestMergeRequests:
    @pytest.fixture(autouse=True)
    def merge_request(self, server):
        merge_request = {"id": 90, "iid": 3, "web_url": "http://x/3", "title": "Fix", "state": "opened"}
        server.add("POST", f"{PROJECT}/merge_requests", merge_request, status=201)
        server.add("PUT", f"{PROJECT}/merge_requests/3", merge_request)

    def test_creates_a_merge_request(self, server, client):
        result = client.create_merge_request("fix", "Fix", "Details", labels=["secureloop", "security"])
        assert result == {"iid": 3, "url": "http://x/3", "title": "Fix", "state": "opened"}
        assert server.sent("POST", f"{PROJECT}/merge_requests") == [
            {
                "source_branch": "fix",
                "target_branch": "main",
                "title": "Fix",
                "description": "Details",
                "remove_source_branch": True,
                "labels": "secureloop,security",
            }
        ]
        assert server.sent("PUT", f"{PROJECT}/merge_requests/3") == []

    def test_assigns_the_reviewers_it_can_find(self, server, client):
        server.add("GET", "/api/v4/users?username=alice", [{"id": 11, "username": "alice"}])
        server.add("GET", "/api/v4/users", [])
        client.create_merge_request("fix", "Fix", "Details", reviewers=["@alice", "@ghost"])
        assert server.sent("PUT", f"{PROJECT}/merge_requests/3") == [{"reviewer_ids": [11]}]


def test_adds_labels_and_keeps_the_old_ones(server, client):
    issue = {"id": 50, "iid": 5, "labels": ["bug"]}
    server.add("GET", f"{PROJECT}/issues/5", issue)
    server.add("PUT", f"{PROJECT}/issues/5", issue)
    client.update_issue_labels(5, ["security", "bug"])
    (body,) = server.sent("PUT", f"{PROJECT}/issues/5")
    assert sorted(body["labels"]) == ["bug", "security"]


@pytest.mark.parametrize(
    ("method", "kind"), [("post_issue_comment", "issues"), ("post_mr_comment", "merge_requests")]
)
def test_posts_a_comment(server, client, method, kind):
    server.add("GET", f"{PROJECT}/{kind}/5", {"id": 50, "iid": 5})
    server.add("POST", f"{PROJECT}/{kind}/5/notes", {"id": 1, "body": "hi"}, status=201)
    getattr(client, method)(5, "hi")
    assert server.sent("POST", f"{PROJECT}/{kind}/5/notes") == [{"body": "hi"}]


class TestVulnerabilities:
    def test_reads_a_vulnerability(self, server, client):
        details = {"id": 9, "title": "SQLi", "severity": "high", "state": "detected", "description": "d"}
        server.add("GET", "/api/v4/vulnerabilities/9", {**details, "report_type": "sast"})
        assert client.get_vulnerability(9) == details

    def test_dismisses_a_vulnerability(self, server, client):
        server.add("POST", "/api/v4/vulnerabilities/9/dismiss", {"id": 9, "state": "dismissed"}, status=201)
        client.dismiss_vulnerability(9, "test fixture")
        assert len(server.sent("POST", "/api/v4/vulnerabilities/9/dismiss")) == 1

    def test_already_dismissed_is_fine(self, server, client):
        server.add("POST", "/api/v4/vulnerabilities/9/dismiss", None, status=304)
        client.dismiss_vulnerability(9, "test fixture")

    def test_no_permission_is_an_error(self, server, client):
        server.add("POST", "/api/v4/vulnerabilities/9/dismiss", {"message": "403 Forbidden"}, status=403)
        with pytest.raises(gitlab.exceptions.GitlabHttpError):
            client.dismiss_vulnerability(9, "test fixture")
