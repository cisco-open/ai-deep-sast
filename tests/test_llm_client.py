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

"""Tests for the LLM client (API key resolution, token tracking)."""

from unittest.mock import patch

import openai
import pytest

from llm_client import LLMClient, TokenUsage

# --- Token usage tracking ---


class TestTokenUsage:
    """Tests for token usage and cost tracking."""

    def test_record_usage(self):
        usage = TokenUsage("gpt-4o")
        usage.record(100, 50, "gpt-4o")
        assert usage.total_input_tokens == 100
        assert usage.total_output_tokens == 50
        assert usage.total_calls == 1

    def test_cumulative_usage(self):
        usage = TokenUsage("gpt-4o")
        usage.record(100, 50)
        usage.record(200, 100)
        assert usage.total_input_tokens == 300
        assert usage.total_output_tokens == 150
        assert usage.total_calls == 2

    def test_cost_estimation(self):
        model = "anthropic/claude-opus-4.7"
        usage = TokenUsage(model)
        # 1M input tokens @ $15 + 1M output tokens @ $75 = $90
        usage.record(1_000_000, 1_000_000, model)
        assert usage.estimated_cost_usd == pytest.approx(90.0, abs=0.01)

    def test_to_dict(self):
        usage = TokenUsage("gpt-4o")
        usage.record(100, 50)
        d = usage.to_dict()
        assert "total_input_tokens" in d
        assert "total_output_tokens" in d
        assert "total_calls" in d
        assert "estimated_cost_usd" in d


# --- LLM Client ---

class TestLLMClient:
    """Tests for the LLM client."""

    def test_is_available(self):
        client = LLMClient("gpt-4o", 500, "https://api.openai.com/v1", "api-key")
        assert client.is_available()

        client = LLMClient("gpt-4o", 500, "https://api.openai.com/v1", None)
        assert not client.is_available()

        client = LLMClient("gpt-4o", 500, None, "api-key")
        assert not client.is_available()

    def test_ensure_client(self):
        client = LLMClient("gpt-4o", 500, "https://api.openai.com/v1", "api-key")
        with patch.object(openai, "OpenAI", autospec=True) as mock_openai:
            client._ensure_client()
            client._ensure_client()
        assert mock_openai.call_count == 1

        client = LLMClient("gpt-4o", 500, "https://api.openai.com/v1", None)
        with pytest.raises(RuntimeError, match="LLM API key or URL has not been set."):
            client._ensure_client()

        client = LLMClient("gpt-4o", 500, None, "api-key")
        with pytest.raises(RuntimeError, match="LLM API key or URL has not been set."):
            client._ensure_client()
