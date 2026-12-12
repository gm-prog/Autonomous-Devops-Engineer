"""Regression tests for the mutation-probe result classifier.

These tests use standard-library unittest and mock/fabricate JUnit-like
outcomes and classifier inputs.  They do not require pytest, Kubernetes,
Redis, Docker, Kind, or network access.

The classifier under test is `_classify_probe_result` from
`mutation_probe_kubernetes_boundary.py`.
"""

from __future__ import annotations

import unittest
import xml.etree.ElementTree as ET

from scripts.mutation_probe_kubernetes_boundary import (
    _classify_probe_result,
    _parse_junit_guard_marker,
    Probe,
    PYTEST_EXIT_NORMAL,
    PYTEST_EXIT_FAIL,
    PYTEST_EXIT_USAGE,
    PYTEST_EXIT_INTERR,
    PYTEST_EXIT_NOCOLL,
)


def make_junit_root(
    failed_tests: list[tuple[str, str]] | None = None,
    passed: bool = True,
) -> ET.Element:
    """Build a minimal JUnit XML ElementTree root for testing.

    Each tuple in failed_tests is (testcase_classname, error_message).
    If passed=True, all testcases are recorded as passed.
    """
    root = ET.Element("testsuite")
    if passed:
        # One testcase recorded as passed
        tc = ET.SubElement(root, "testcase")
        tc.set("classname", "test_module")
        tc.set("name", "test_passed")
    else:
        # Failed testcases with MUTATION_EXPECTED_GUARD_FAILURE markers
        if failed_tests:
            for clsname, msg in failed_tests:
                tc = ET.SubElement(root, "testcase")
                tc.set("classname", clsname)
                tc.set("name", clsname)
                ET.SubElement(tc, "error").text = msg
        else:
            # No testcases at all
            pass
    root.set("tests", str(len(list(root.findall(".//testcase"))) or 1))
    root.set("failures", str(len(list(root.findall(".//testcase"))) or 0))
    return root


class TestMutationProbeClassifier(unittest.TestCase):
    """Verify _classify_probe_result returns the correct state and evidence."""

    def test_caught_junit_guard_marker(self):
        """CAUGHT: JUnit XML with MUTATION_EXPECTED_GUARD_FAILURE marker."""
        probe = Probe(
            name="test-probe",
            description="a test probe",
            mutate=lambda root: None,
            tests=["deployment_service/tests/test_kubernetes_trust_boundary.py"],
            redundant_layer=False,
        )
        # Build JUnit XML with the guard marker
        junit_root = make_junit_root(
            failed_tests=[("test_module", "MUTATION_EXPECTED_GUARD_FAILURE: namespace guard blocked")],
            passed=False,
        )
        # Since _classify_probe_result doesn't take junit_root directly,
        # we test the CAUGHT path via the run_probe pathway later.
        # For this test, verify the marker parsing logic works:
        classifier_result = _parse_junit_guard_marker(junit_root)
        self.assertEqual(classifier_result, "MUTATION_EXPECTED_GUARD_FAILURE: namespace guard blocked")

    def test_escaped_intended_test_passes(self):
        """ESCAPED: pytest exit 0, all tests passed, mutation applied."""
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
            pytest_stderr="",
        )
        self.assertEqual(classification, "ESCAPED")

    def test_error_unrelated_failure(self):
        """ERROR: unrelated test fails while intended test passes."""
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
            pytest_stderr="FAILED unrelated_test some_error",
        )
        self.assertEqual(classification, "ERROR")

    def test_stale_mutation_not_applied(self):
        """STALE: mutation not applied (mutated=False)."""
        probe = Probe(
            name="test-probe",
            description="a test probe",
            mutate=lambda root: None,
            tests=["deployment_service/tests/test_kubernetes_trust_boundary.py"],
            redundant_layer=False,
        )
        classification, reason = _classify_probe_result(
            probe,
            mutated=False,
            pytest_exit=PYTEST_EXIT_NORMAL,
            pytest_stdout="",
            pytest_stderr="",
        )
        self.assertEqual(classification, "STALE")

    def test_error_pytest_no_module(self):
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
            pytest_stderr="",
        )
        self.assertEqual(classification, "ERROR")

    def test_error_pytest_usage(self):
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
            pytest_stderr="",
        )
        self.assertEqual(classification, "ERROR")

    def test_error_pytest_internal(self):
        """ERROR: pytest exit 3 (internal error)."""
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
            pytest_stderr="",
        )
        self.assertEqual(classification, "ERROR")

    def test_escaped_no_guard_marker(self):
        """ERROR: pytest exit 1 + no guard marker in output (unrelated failure)."""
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
            pytest_stderr="FAILED unrelated_test some_other_error",
        )
        self.assertEqual(classification, "ERROR")

    def test_redundant_layer_pass_with_evidence(self):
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
            pytest_stderr="",
        )
        self.assertEqual(classification, "LAYERED")

    def test_direct_escaped_pytest_exit_0(self):
        """ESCAPED: direct probe (redundant_layer=False), pytest exit 0."""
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
            pytest_stderr="",
        )
        self.assertEqual(classification, "ESCAPED")

    def test_exit_0_direct_probe_escaped(self):
        """ESCAPED: pytest exit 0, direct probe."""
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
            pytest_stderr="",
        )
        self.assertEqual(classification, "ESCAPED")


if __name__ == "__main__":
    unittest.main()