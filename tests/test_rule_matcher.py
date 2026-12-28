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

"""Tests for the rule matcher."""

import pytest

from asvs_loader import ASVSLoader
from codeguard_loader import CodeGuardLoader
from rule_matcher import RuleMatcher


def _match(body):
    asvs, codeguard = ASVSLoader(), CodeGuardLoader()
    asvs.load()
    codeguard.load()
    matcher = RuleMatcher(asvs=asvs, codeguard=codeguard)
    return matcher.match_function({"name": "view", "body": body, "language": "python"})


@pytest.mark.parametrize("body", [
    "@login_required\ndef protected_view():\n    pass\n",
    "class Views:\n    @login_required\n    def get(self):\n        pass\n",
])
def test_login_required_decorator_matches(body):
    result = _match(body)
    assert "6.1.1" in result.asvs_ids
    assert "codeguard-0-authentication-mfa" in result.codeguard_ids


def test_requires_auth_decorator_matches():
    body = "@requires_auth\ndef protected_view():\n    pass\n"
    result = _match(body)
    assert "6.1.1" in result.asvs_ids
