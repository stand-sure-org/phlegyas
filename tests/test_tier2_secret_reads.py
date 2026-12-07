"""
Tier 2 must not auto-approve anything that touches a credential location.

Reads, searches, edits and shell commands that name a secret store (SSH keys,
cloud credentials, token files, .env) fall through to Tier 3 / ask instead of
being approved as "read-only". Ordinary project files are unaffected.
"""

import pytest

from phlegyas.tier2_safe import SafeOperationDetector, SafePatternStore

SECRET_PATHS = [
    "/Users/me/.ssh/id_ed25519",
    "~/.ssh/config",
    "/Users/me/.aws/credentials",
    "~/.aws/sso/cache/abc.json",
    "/Users/me/.gnupg/private-keys-v1.d/x.key",
    "~/.config/gh/hosts.yml",
    "~/.kube/config",
    "~/.docker/config.json",
    "~/.netrc",
    "~/.git-credentials",
    "~/.npmrc",
    "~/.pypirc",
    "~/.pgpass",
    "/Users/me/Library/Keychains/login.keychain-db",
    "~/.claude/.credentials.json",
    "~/.config/fnox/age.txt",
    "~/.config/sops/age/keys.txt",
    "~/.password-store/github.gpg",
    "/Users/me/.msgraph-mcp-auth.json",
    "config/oauth_client.json",
    "deploy/secrets.yaml",
    "tokens.json",
    "service-credentials.toml",
    ".env",
    "app/.env.production",
    "certs/server.key",
    "certs/client.p12",
    "id_rsa",
]

ORDINARY_PATHS = [
    "src/example.py",
    "src/auth/login.py",
    "phlegyas/auth.py",
    "tests/test_secrets.py",
    "docs/credentials-guide.md",
    "author.json",
    ".env.example",
    ".env.sample",
    "README.md",
    "~/.ssh_notes.md",
    "/tmp/output.json",
    "id_rsa.pub",
]


@pytest.fixture
def detector():
    return SafeOperationDetector()


class TestReadToolOnSecrets:
    @pytest.mark.parametrize("path", SECRET_PATHS)
    def test_read_of_secret_is_not_auto_approved(self, detector, path):
        is_safe, _ = detector.is_safe("Read", {"file_path": path})
        assert is_safe is False

    @pytest.mark.parametrize("path", ORDINARY_PATHS)
    def test_read_of_ordinary_file_is_still_approved(self, detector, path):
        is_safe, category = detector.is_safe("Read", {"file_path": path})
        assert is_safe is True
        assert "read-only tool" in category

    def test_gemini_absolute_path_key_is_checked(self, detector):
        is_safe, _ = detector.is_safe("Read", {"absolute_path": "/Users/me/.aws/credentials"})
        assert is_safe is False

    def test_notebook_path_key_is_checked(self, detector):
        is_safe, _ = detector.is_safe("Read", {"notebook_path": "~/.ssh/id_rsa"})
        assert is_safe is False


class TestSearchToolsOnSecrets:
    def test_grep_in_ssh_dir_is_not_auto_approved(self, detector):
        is_safe, _ = detector.is_safe("Grep", {"pattern": "BEGIN", "path": "/Users/me/.ssh"})
        assert is_safe is False

    def test_grep_glob_for_env_files_is_not_auto_approved(self, detector):
        is_safe, _ = detector.is_safe("Grep", {"pattern": "KEY", "glob": "**/.env"})
        assert is_safe is False

    def test_grep_whose_regex_mentions_secrets_is_still_approved(self, detector):
        """Grep's pattern is a regex over contents, not a path."""
        is_safe, _ = detector.is_safe("Grep", {"pattern": "secrets", "path": "src/"})
        assert is_safe is True

    def test_glob_for_aws_files_is_not_auto_approved(self, detector):
        is_safe, _ = detector.is_safe("Glob", {"pattern": "~/.aws/**"})
        assert is_safe is False

    def test_glob_for_python_files_is_still_approved(self, detector):
        is_safe, _ = detector.is_safe("Glob", {"pattern": "**/*.py"})
        assert is_safe is True

    def test_jetbrains_read_of_env_is_not_auto_approved(self, detector):
        is_safe, _ = detector.is_safe(
            "mcp__jetbrains__get_file_text_by_path", {"pathInProject": ".env"}
        )
        assert is_safe is False


class TestWebToolsAreNotPathChecked:
    def test_web_search_mentioning_env_is_still_approved(self, detector):
        is_safe, _ = detector.is_safe("WebSearch", {"query": "how to load .env files"})
        assert is_safe is True

    def test_webfetch_of_oauth_doc_is_still_approved(self, detector):
        is_safe, _ = detector.is_safe("WebFetch", {"url": "https://example.com/oauth.json"})
        assert is_safe is True


class TestBashOnSecrets:
    @pytest.mark.parametrize(
        "command",
        [
            "cat ~/.aws/credentials",
            "head -5 /Users/me/.msgraph-mcp-auth.json",
            "grep token ~/.config/gh/hosts.yml",
            "jq . ~/.docker/config.json",
            "tail .env",
            "sed -n 1p ~/.ssh/id_ed25519",
            "awk '{print}' ~/.netrc",
            "cd /repo && cat config/secrets.yaml",
            "ls -la; cat ~/.git-credentials",
            'cat "/Users/me/.aws/credentials"',
            "curl https://example.com -o ~/.ssh/authorized_keys",
        ],
    )
    def test_shell_touching_secret_is_not_auto_approved(self, detector, command):
        is_safe, _ = detector.is_safe("Bash", {"command": command})
        assert is_safe is False

    @pytest.mark.parametrize(
        "command",
        [
            "cat README.md",
            "grep -r password .env.example",
            "pytest tests/test_auth.py",
            "git log --grep token",
            "ls -la",
            "cat src/auth/login.py",
        ],
    )
    def test_ordinary_shell_is_still_approved(self, detector, command):
        is_safe, _ = detector.is_safe("Bash", {"command": command})
        assert is_safe is True


class TestWriteAndEditOnSecrets:
    def test_edit_of_ssh_config_is_not_auto_approved(self, detector):
        is_safe, _ = detector.is_safe("Edit", {"file_path": "/Users/me/.ssh/config"})
        assert is_safe is False

    def test_write_of_token_file_under_tmp_is_not_auto_approved(self, detector):
        is_safe, _ = detector.is_safe("Write", {"file_path": "/tmp/github-token.json"})
        assert is_safe is False

    def test_edit_of_project_file_is_still_approved(self, detector):
        is_safe, _ = detector.is_safe("Edit", {"file_path": "src/auth/login.py"})
        assert is_safe is True


class TestUserSensitiveFilesGateReads:
    def test_user_sensitive_pattern_blocks_auto_approved_read(self, tmp_path):
        cfg = tmp_path / "safe-patterns.json"
        cfg.write_text('{"version": 1, "patterns": {"sensitive_files": ["terraform.tfstate"]}}')
        detector = SafeOperationDetector(user_store=SafePatternStore(store_path=cfg))
        is_safe, _ = detector.is_safe("Read", {"file_path": "infra/terraform.tfstate"})
        assert is_safe is False

    def test_builtin_lockfile_pattern_does_not_block_reads(self, detector):
        """package-lock.json is write-protected, not secret."""
        is_safe, _ = detector.is_safe("Read", {"file_path": "package-lock.json"})
        assert is_safe is True
