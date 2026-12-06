# Copyright 2026 Cisco Systems, Inc. and its affiliates
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

"""Tests for the deep scan Orchestrator and standalone CLI."""

import json
import os
import sys
from unittest.mock import MagicMock, patch

import pytest

from deepscan import DEFAULT_MAX_TOKENS, Orchestrator, main

PYTHON_SAMPLE = '''\
def handle_login(username, password):
    query = f"SELECT * FROM users WHERE name='{username}'"
    return db.execute(query)

def safe_function():
    return "hello"
'''

JAVA_SAMPLE = '''\
public class App {
    public void processInput(String input) {
        System.out.println(input);
    }
}
'''


@pytest.fixture
def scan_dir(tmp_path):
    """Create a directory with sample files to scan."""
    (tmp_path / "app.py").write_text(PYTHON_SAMPLE)
    (tmp_path / "App.java").write_text(JAVA_SAMPLE)
    return str(tmp_path)


@pytest.fixture
def output_dir(tmp_path):
    d = str(tmp_path / "reports")
    os.makedirs(d, exist_ok=True)
    return d


@pytest.fixture
def make_orchestrator(output_dir):
    """Build an Orchestrator writing to output_dir, as main() would."""
    def _make(target, **kwargs):
        return Orchestrator(
            target=target,
            db_path=os.path.join(output_dir, "deepscan.db"),
            output_dir=output_dir,
            **kwargs,
        )
    return _make


# --- Dry run (no LLM) ---

class TestDryRun:
    """Tests for dry-run mode (index only, no LLM calls)."""

    def test_dry_run(self, scan_dir, output_dir, make_orchestrator):
        # No API key configured: dry run must not need one.
        results = make_orchestrator(scan_dir, dry_run=True).run()

        assert results["success"] is True
        assert results["target"] == scan_dir
        assert results["phases"].get("dry_run") is True
        idx = results["phases"]["index"]
        assert idx["files_parsed"] == 2
        assert idx["functions_found"] >= 3  # handle_login, safe_function, processInput
        assert results["phases"]["coverage_items"] == 2  # 2 files
        assert os.path.exists(os.path.join(output_dir, "deepscan_index.json"))
        assert isinstance(results["elapsed_seconds"], float)

    def test_dry_run_single_file(self, tmp_path, make_orchestrator):
        f = tmp_path / "single.py"
        f.write_text("def foo(): pass\ndef bar(): pass\n")
        results = make_orchestrator(str(f), dry_run=True).run()
        assert results["success"] is True
        assert results["phases"]["index"]["functions_found"] == 2

    def test_dry_run_empty_directory(self, tmp_path, make_orchestrator):
        empty = tmp_path / "empty"
        empty.mkdir()
        results = make_orchestrator(str(empty), dry_run=True).run()
        assert results["success"] is False
        assert "No functions found" in results.get("error", "")


# --- Pre-flight checks ---

class TestPreflight:
    """Tests for pre-flight validation."""

    def test_nonexistent_target(self, make_orchestrator):
        results = make_orchestrator("/nonexistent/path", dry_run=True).run()
        assert results["success"] is False

    def test_preflight_checks_api_key(self, scan_dir, make_orchestrator):
        results = make_orchestrator(scan_dir, dry_run=False, llm_api_key=None).run()
        assert results["success"] is False
        assert "Pre-flight" in results.get("error", "")


# --- Full pipeline (mocked LLM) ---

class TestFullPipeline:
    """Tests for the full pipeline with mocked LLM."""

    def test_full_pipeline_with_mock(self, scan_dir, make_orchestrator):
        # Mock the LLM client's chat method
        mock_response = json.dumps([{
            "vulnerability_class": "sql-injection",
            "description": "SQL injection via f-string",
            "cwe": "CWE-89",
            "severity_tier": "ERROR",
            "severity_cvss": 8.5,
        }])
        mock_triage_response = json.dumps({
            "verdict": "true-positive",
            "confidence": 0.95,
            "evidence_report": "Confirmed SQL injection. User input in f-string query.",
        })

        with patch("deepscan.LLMClient") as MockLLM:
            mock_instance = MagicMock()
            mock_instance.is_available.return_value = True
            mock_instance.usage = MagicMock()
            mock_instance.usage.to_dict.return_value = {
                "total_input_tokens": 500,
                "total_output_tokens": 200,
                "total_calls": 5,
                "estimated_cost_usd": 0.0225,
            }
            # Alternate between detector and triager responses
            mock_instance.chat.side_effect = [
                (mock_response, {"input_tokens": 100, "output_tokens": 50}),  # detect func 1
                (mock_response, {"input_tokens": 100, "output_tokens": 50}),  # detect func 2
                (mock_response, {"input_tokens": 100, "output_tokens": 50}),  # detect func 3
                ("[]", {"input_tokens": 50, "output_tokens": 5}),  # exploratory batch
                (mock_triage_response, {"input_tokens": 200, "output_tokens": 100}),  # triage 1
            ]
            MockLLM.return_value = mock_instance

            orch = make_orchestrator(
                scan_dir,
                repo_url="https://github.com/test/repo",
                commit_sha="abc123",
                llm_url="https://llm.example/v1",
                llm_api_key="test-key",
                llm_model="gpt-4o",
            )
            results = orch.run()

        MockLLM.assert_called_with(
            "gpt-4o", DEFAULT_MAX_TOKENS, "https://llm.example/v1", "test-key")
        assert results["success"] is True
        assert "detection" in results["phases"]
        assert "triage" in results["phases"]
        assert "reports" in results["phases"]

        # Check reports exist
        md_path = results["phases"]["reports"]["markdown"]
        json_path = results["phases"]["reports"]["json"]
        assert os.path.exists(md_path)
        assert os.path.exists(json_path)
        with open(md_path) as f:
            assert "**Model**: gpt-4o" in f.read()


# --- Incremental indexing ---

class TestIncremental:
    """Tests for incremental re-indexing."""

    def test_incremental_reuses_index(self, scan_dir, make_orchestrator):
        # First run
        r1 = make_orchestrator(scan_dir, dry_run=True).run()
        assert r1["phases"]["index"]["files_parsed"] == 2

        # Second run — should skip unchanged files
        r2 = make_orchestrator(scan_dir, dry_run=True).run()
        assert r2["phases"]["index"]["files_skipped"] == 2
        assert r2["phases"]["index"]["files_parsed"] == 0


# --- CLI args ---

class TestCLI:
    """Tests for how main() resolves CLI args, env vars and defaults."""

    def _run_main(self, monkeypatch, argv, env):
        for var in ("LLM_BASE_URL", "LLM_API_KEY", "LLM_MODEL"):
            monkeypatch.delenv(var, raising=False)
        for var, value in env.items():
            monkeypatch.setenv(var, value)
        monkeypatch.setattr(sys, "argv", ["deepscan.py", "--target", "src", *argv])

        with patch("deepscan.Orchestrator") as MockOrch, \
                patch("deepscan._get_git_commit", return_value="deadbeef"):
            MockOrch.return_value.run.return_value = {"success": True}
            with pytest.raises(SystemExit) as exc:
                main()
        assert exc.value.code == 0
        return MockOrch.call_args.kwargs

    def test_builtin_defaults(self, monkeypatch):
        kwargs = self._run_main(monkeypatch, [], {})
        assert kwargs["output_dir"] == "security-reports"
        assert kwargs["db_path"] == "security-reports/deepscan.db"
        assert kwargs["commit_sha"] == "deadbeef"
        assert kwargs["llm_url"] == "https://api.openai.com/v1"
        assert kwargs["llm_api_key"] is None
        assert kwargs["llm_model"] == "gpt-4o"
        assert kwargs["max_tokens"] == DEFAULT_MAX_TOKENS
        assert kwargs["dry_run"] is False
        assert kwargs["show_needs_review"] is False

    def test_env_overrides_defaults(self, monkeypatch):
        kwargs = self._run_main(monkeypatch, ["--output-dir", "out"], {
            "LLM_BASE_URL": "https://env.example/v1",
            "LLM_API_KEY": "env-key",
            "LLM_MODEL": "env-model",
        })
        assert kwargs["db_path"] == "out/deepscan.db"
        assert kwargs["llm_url"] == "https://env.example/v1"
        assert kwargs["llm_api_key"] == "env-key"
        assert kwargs["llm_model"] == "env-model"

    def test_cli_args_override_env(self, monkeypatch):
        kwargs = self._run_main(monkeypatch, [
            "--db-path", "custom.db",
            "--commit", "abc123",
            "--llm-url", "https://cli.example/v1",
            "--llm-api-key", "cli-key",
            "--llm-model", "cli-model",
            "--dry-run",
        ], {
            "LLM_BASE_URL": "https://env.example/v1",
            "LLM_API_KEY": "env-key",
            "LLM_MODEL": "env-model",
        })
        assert kwargs["db_path"] == "custom.db"
        assert kwargs["commit_sha"] == "abc123"
        assert kwargs["llm_url"] == "https://cli.example/v1"
        assert kwargs["llm_api_key"] == "cli-key"
        assert kwargs["llm_model"] == "cli-model"
        assert kwargs["dry_run"] is True
