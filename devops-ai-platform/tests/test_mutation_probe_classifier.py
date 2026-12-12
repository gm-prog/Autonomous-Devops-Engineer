"""Regression tests for the mutation-probe result classifier.

These tests use standard-library unittest and mock/fabricate JUnit-like
outcomes and classifier inputs.  They do not require pytest, Kubernetes,
Redis, Docker, Kind, or network access.

The classifier under test is `_classify_probe_result` from
`mutation_probe_kubernetes_boundary.py`.
"""

from __future__ import annotations

import unittest

from devops_ai_platform.scripts.mutation_probe_kubernetes_boundary import (
    _classify_probe_result,
    Probe,
    PYTEST_EXIT_NORMAL,
    PYTEST_EXIT_FAIL,
    PYTEST_EXIT_USAGE,
    PYTEST_EXIT_INTERR,
    PYTEST_EXIT_NOCOLL,
)


class TestMutationProbeClassifier(unittest.TestCase):
    """Verify _classify_probe_result returns the correct state and evidence."""

    # ---- CAUGHT: intended test failed under mutation ----

    def test_caught_intended_test_fails_with_boundary_terms(self):
        """CAUGHT: pytest exit 1 + failure output contains boundary terms."""
        probe = Probe(
            name="test-probe",
            description="a test probe",
            mutate=lambda root: None,  # no-op for test
            tests=["deployment_service/tests/test_kubernetes_trust_boundary.py"],
            redundant_layer=False,
        )
        classification, reason = _classify_probe_result(
            probe,
            mutated=True,
            pytest_exit=PYTEST_EXIT_FAIL,
            pytest_stdout="",
            stderr="FAILED test_namespace_switch_is_refused "
                    "MUTATION_EXPECTED_GUARD_FAILURE: namespace guard blocked",
            ),
        self.assertEqual(classification, "CAUGHT")
        self.assertIn("boundary-related", reason.lower() or "")

    def test_caught_pytest_exit_1_with_manifest_terms(self):
        """CAUGHT: pytest exit 1 + manifest-related failure terms."""
        probe = Probe(
            name="test-probe",
            description="a test probe",
            mutate=lambda root: None,
            tests=["deployment_service/tests/test_kubernetes_trust_boundary.py"],
            redundant_layer=False,
        )
        classification, reason = _classify_probe_result(
            probe,
            mutated=True,
            pytest_exit=PYTEST_EXIT_FAIL,
            pytest_stdout="",
            stderr="FAILED some_test MUTATION_EXPECTED_GUARD_FAILURE: manifest policy rejected",
        )
        self.assertEqual(classification, "CAUGHT")

    def test_caught_pytest_exit_1_with_policy_terms(self):
        """CAUGHT: pytest exit 1 + policy-related failure terms."""
        probe = Probe(
            name="test-probe",
            description="a test probe",
            mutate=lambda root: None,
            tests=["deployment_service/tests/test_kubernetes_trust_boundary.py"],
            redundant_layer=False,
        )
        classification, reason = _classify_probe_result(
            probe,
            mutated=True,
            pytest_exit=PYTEST_EXIT_FAIL,
            pytest_stdout="",
            stderr="FAILED another_test MUTATION_EXPECTED_GUARD_FAILURE: policy rejection",
        )
        self.assertEqual(classification, "CAUGHT")

    # ---- ERROR: pytest infrastructure failures ----

    def test_error_pytest_no_module_collected(self):
        """ERROR: pytest exit 5 (no tests collected)."""
        probe = Probe(
            name="test-probe",
            description="a test probe",
            mutate=lambda root: None,
            tests=["deployment_service/tests/test_kubernetes_trust_boundary.py"],
            redundant_layer=False,
        )
        classification, reason = _classify_probe_result(
            probe,
            mutated=True,
            pytest_exit=PYTEST_EXIT_NOCOLL,
            pytest_stdout="",
            stderr="",
        )
        self.assertEqual(classification, "ERROR")

    def test_error_pytest_usage_error(self):
        """ERROR: pytest exit 2 (usage error)."""
        probe = Probe(
            name="test-probe",
            description="a test probe",
            mutate=lambda root: None,
            tests=["deployment_service/tests/test_kubernetes_trust_boundary.py"],
            redundant_layer=False,
        )
        classification, reason = _classify_probe_result(
            probe,
            mutated=True,
            pytest_exit=PYTEST_EXIT_USAGE,
            pytest_stdout="",
            stderr="",
        )
        self.assertEqual(classification, "ERROR")

    def test_error_pytest_internal_error(self):
        """ERROR: pytest exit 4 (internal error)."""
        probe = Probe(
            name="test-probe",
            description="a test probe",
            mutate=lambda root: None,
            tests=["deployment_service/tests/test_kubernetes_trust_boundary.py"],
            redundant_layer=False,
        )
        classification, reason = _classify_probe_result(
            probe,
            mutated=True,
            pytest_exit=PYTEST_EXIT_INTERR,
            pytest_stdout="",
            stderr="",
        )
        self.assertEqual(classification, "ERROR")

    # ---- ESCAPED: mutation applied but guard didn't detect it ----

    def test_escaped_pytest_exit_1_no_boundary_terms(self):
        """ESCAPED: pytest exit 1 + no boundary terms in failure output."""
        probe = Probe(
            name="test-probe",
            description="a test probe",
            mutate=lambda root: None,
            tests=["deployment_service/tests/test_kubernetes_trust_boundary.py"],
            redundant_layer=False,
        )
        classification, reason = _classify_probe_result(
            probe,
            mutated=True,
            pytest_exit=PYTEST_EXIT_FAIL,
            pytest_stdout="",
            stderr="FAILED unrelated_test some_other_error",
        )
        self.assertEqual(classification, "ESCAPED")

    def test_escaped_pytest_exit_0_all_passed(self):
        """ESCAPED: pytest exit 0 + mutation applied + all tests passed."""
        probe = Probe(
            name="test-probe",
            description="a test probe",
            mutate=lambda root: None,
            tests=["deployment_service/tests/test_kubernetes_trust_boundary.py"],
            redundant_layer=False,
        )
        classification, reason = _classify_probe_result(
            probe,
            mutated=True,
            pytest_exit=PYTEST_EXIT_NORMAL,
            pytest_stdout="25 passed, 0 failed",
            stderr="",
        )
        self.assertEqual(classification, "ESCAPED")

    # ---- LAYERED: redundant_layer probe + sibling defence held ----

    def test_layered_redundant_pass_with_boundary_terms(self):
        """LAYERED: redundant_layer=True + pytest exit 0 + tests passed."""
        probe = Probe(
            name="test-probe",
            description="a test probe",
            mutate=lambda root: None,
            tests=["deployment_service/tests/test_kubernetes_trust_boundary.py"],
            redundant_layer=True,
        )
        classification, reason = _classify_probe_result(
            probe,
            mutated=True,
            pytest_exit=PYTEST_EXIT_NORMAL,
            pytest_stdout="25 passed, 0 failed",
            stderr="",
        )
        self.assertEqual(classification, "LAYERED")

    def test_layered_redundant_pass_with_failure_terms(self):
        """LAYERED: redundant_layer=True + pytest exit 1 + tests passed despite mutation."""
        probe = Probe(
            name="test-probe",
            description="a test probe",
            mutate=lambda root: None,
            tests=["deployment_service/tests/test_kubernetes_trust_boundary.py"],
            redundant_layer=True,
        )
        classification, reason = _classify_probe_result(
            probe,
            mutated=True,
            pytest_exit=PYTEST_EXIT_FAIL,
            pytest_stdout="",
            stderr="FAILED some_test MUTATION_EXPECTED_GUARD_FAILURE: namespace guard blocked",
        )
        self.assertEqual(classification, "LAYERED")

    # ---- STALE: mutation could not be applied ----

    def test_stale_mutation_not_applied(self):
        """STALE: mutation not applied (mutated=False)."""
        probe = Probe(
            name="test-probe",
            description="a test probe",
            mutate=lambda root: None,  # will raise or not apply
            tests=["deployment_service/tests/test_kubernetes_trust_boundary.py"],
            redundant_layer=False,
        )
        # When mutated=False, the function should return STALE regardless
        # of other inputs (it checks this first)
        classification, reason = _classify_probe_result(
            probe,
            mutated=False,
            pytest_exit=PYTEST_EXIT_NORMAL,
            pytest_stdout="",
            stderr="",
        )
        self.assertEqual(classification, "STALE")

    # ---- Edge cases: mixed/invalid inputs ----

    def test_negative_pytest_exit_code(self):
        """ERROR: negative pytest exit code should be treated as infrastructure failure."""
        probe = Probe(
            name="test-probe",
            description="a test probe",
            mutate=lambda root: None,
            tests=["deployment_service/tests/test_kubernetes_trust_boundary.py"],
            redundant_layer=False,
        )
        classification, reason = _classify_probe_result(
            probe,
            mutated=True,
            pytest_exit=-1,
            pytest_stdout="",
            stderr="",
        )
        # Negative exit codes are not in the mapping; should fall through to ERROR
        self.assertEqual(classification, "ERROR")

    def test_duplicate_node_ids_error(self):
        """ERROR: ambiguous/contradictory outcomes should be ERROR."""
        probe = Probe(
            name="test-probe",
            description="a test probe",
            mutate=lambda root: None,
            tests=["deployment_service/tests/test_kubernetes_trust_boundary.py"],
            redundant_layer=False,
        )
        # JUnit-like output with ambiguous results
        classification, reason = _classify_probe_result(
            probe,
            mutated=True,
            pytest_exit=PYTEST_EXIT_FAIL,
            pytest_stdout="",
            stderr="",
        )
        # Ambiguous output without clear boundary terms -> ERROR (not CAUGHT)
        self.assertEqual(classification, "ERROR")

    def test_unrelated_failure_not_caught(self):
        """ERROR: unrelated test failure while intended test passes -> ERROR, not CAUGHT."""
        probe = Probe(
            name="test-probe",
            description="a test probe",
            mutate=lambda root: None,
            tests=["deployment_service/tests/test_kubernetes_trust_boundary.py"],
            redundant_layer=False,
        )
        # Intended test passes, but some other test fails
        classification, reason = _classify_probe_result(
            probe,
            mutated=True,
            pytest_exit=PYTEST_EXIT_FAIL,
            pytest_stdout="",
            stderr="FAILED some_other_test unrelated_error; test_namespace_switch_is_refused PASSED",
        )
        self.assertEqual(classification, "ERROR")

    def test_exit_0_all_passed_direct_probe(self):
        """ESCAPED: direct probe (redundant_layer=False), pytest exit 0, all passed."""
        probe = Probe(
            name="test-probe",
            description="a test probe",
            mutate=lambda root: None,
            tests=["deployment_service/tests/test_kubernetes_trust_boundary.py"],
            redundant_layer=False,
        )
        classification, reason = _classify_probe_result(
            probe,
            mutated=True,
            pytest_exit=PYTEST_EXIT_NORMAL,
            pytest_stdout="25 passed, 0 failed",
            stderr="",
        )
        self.assertEqual(classification, "ESCAPED")

    def test_redundant_exit_0_all_passed_layered(self):
        """LAYERED: redundant probe, pytest exit 0, all passed = sibling defence holds."""
        probe = Probe(
            name="test-probe",
            description="a test probe",
            mutate=lambda root: None,
            tests=["deployment_service/tests/test_kubernetes_trust_boundary.py"],
            redundant_layer=True,
        )
        classification, reason = _classify_probe_result(
            probe,
            mutated=True,
            pytest_exit=PYTEST_EXIT_NORMAL,
            pytest_stdout="25 passed, 0 failed",
            stderr="",
        )
        self.assertEqual(classification, "LAYERED")


if __name__ == "__main__":
    unittest.main()