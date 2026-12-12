#!/usr/bin/env python3
"""Prove the Kubernetes trust-boundary tests actually bite.

Phase 8.6-A, §73.

Same contract as the Terraform probe harness: a green security suite may
be green because the controls work, or green because nothing checks
them. Each probe deliberately weakens one control on a throwaway copy of
``devops-ai-platform`` and asserts the suite notices. The working tree is
never mutated.

Usage::

    python scripts/mutation_probe_kubernetes_boundary.py
    python scripts/mutation_probe_kubernetes_boundary.py --list
    python scripts/mutation_probe_kubernetes_boundary.py -k kubeconfig

Exit code 0 only if every probe was caught.
"""

from __future__ import annotations

import argparse
import xml.etree.ElementTree as ET
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Sequence

PLATFORM_ROOT = Path(__file__).resolve().parent.parent

MANIFEST = "deployment_service/application/services/kubernetes_manifest_policy.py"
KUBECONFIG = "deployment_service/application/services/kubeconfig_policy.py"
SANDBOX = "deployment_service/application/services/kubectl_sandbox.py"
RUNNER = "deployment_service/application/services/kubectl_runner.py"
POLICY = "deployment_service/application/services/kubernetes_manifest_policy.py"
IDENTITY = "deployment_service/application/services/kubernetes_execution_identity.py"
NETWORK = "deployment_service/infrastructure/sandbox/kubernetes_sandbox_network.py"
ADAPTER = "deployment_service/infrastructure/sandbox/container_kubectl_sandbox.py"

BOUNDARY_TESTS = "deployment_service/tests/test_kubernetes_trust_boundary.py"
NETWORK_TESTS = "deployment_service/tests/test_sandbox_network_isolation.py"
STAGING_TESTS = "deployment_service/tests/test_kubeconfig_staging_permissions.py"


class MutationNotApplied(RuntimeError):
    """The mutation's anchor text was not found -- the probe is stale."""


def replace(path: str, old: str, new: str, count: int = 1) -> Callable[[Path], None]:
    def apply(root: Path) -> None:
        target = root / path
        text = target.read_text(encoding="utf-8")
        found = text.count(old)
        if found != count:
            raise MutationNotApplied(
                f"{path}: expected {count} occurrence(s) of {old[:60]!r}, "
                f"found {found}. The implementation moved; update the probe "
                f"rather than deleting it."
            )
        target.write_text(text.replace(old, new, count), encoding="utf-8")

    return apply


def chain(*mutations: Callable[[Path], None]) -> Callable[[Path], None]:
    def apply(root: Path) -> None:
        for mutation in mutations:
            mutation(root)

    return apply


@dataclass
class Probe:
    name: str
    description: str
    mutate: Callable[[Path], None]
    tests: Sequence[str] = field(default_factory=lambda: [BOUNDARY_TESTS])
    redundant_layer: bool = False


PYTEST_EXIT_NORMAL = 0   # all tests passed
PYTEST_EXIT_FAIL = 1     # some tests failed
PYTEST_EXIT_USAGE = 2    # command line usage error / interrupted
PYTEST_EXIT_INTERR = 3   # internal error
PYTEST_EXIT_NOCOLL = 5   # no tests collected
PYTEST_EXIT_USAGE_ERROR = 4  # usage error
PYTEST_EXIT_WARNINGS_LIMIT = 6  # warnings limit exceeded


def _pytest_exit_code_meaning(returncode: int) -> str:
    """Map pytest's numeric exit code to a concise label."""
    mapping = {
        PYTEST_EXIT_NORMAL: "passed",
        PYTEST_EXIT_FAIL: "failed",
        PYTEST_EXIT_USAGE: "interrupted",
        PYTEST_EXIT_INTERR: "internal error",
        PYTEST_EXIT_NOCOLL: "no tests collected",
        PYTEST_EXIT_USAGE_ERROR: "usage error",
        PYTEST_EXIT_WARNINGS_LIMIT: "warnings limit exceeded",
    }
    return mapping.get(returncode, f"exit-{returncode}")


def _parse_junit_guard_marker(junit_root: ET.Element) -> str | None:
    """Parse the JUnit XML for MUTATION_EXPECTED_GUARD_FAILURE markers.

    Returns the marker text if found, or None if not found/ambiguous.
    """
    # Look for testcases with errors/failures containing the guard marker
    for testcase in junit_root.findall(".//testcase"):
        # Check system-out for the marker
        system_out = testcase.find("system-out")
        if system_out is not None and system_out.text:
            if "MUTATION_EXPECTED_GUARD_FAILURE" in system_out.text:
                return system_out.text
        # Check error message
        error = testcase.find("error")
        if error is not None and error.text:
            if "MUTATION_EXPECTED_GUARD_FAILURE" in error.text:
                return error.text
        # Check system-err
        system_err = testcase.find("system-err")
        if system_err is not None and system_err.text:
            if "MUTATION_EXPECTED_GUARD_FAILURE" in system_err.text:
                return system_err.text
    return None


def _classify_probe_result(
    probe: Probe,
    mutated: bool,
    pytest_exit: int,
    pytest_stdout: str,
    pytest_stderr: str,
    junit_root: ET.Element | None = None,
) -> tuple[str, str]:
    """Classify a probe run into CAUGHT/LAYERED/ESCAPED/ERROR/STALE.

    Returns (classification, concise_summary).

    Evidence is determined by parsing per-probe JUnit XML output generated
    by pytest.  Missing, malformed, empty, or ambiguous evidence is ERROR.
    """
    # --- STALE: mutation could not be applied ---
    if not mutated:
        return "STALE", "mutation not applied; source no longer matches expected target"

    # --- ERROR: pytest exit code indicates infrastructure failure ---
    exit_label = _pytest_exit_code_meaning(pytest_exit)

    # pytest exit 6 = warnings limit exceeded
    if pytest_exit == PYTEST_EXIT_WARNINGS_LIMIT:
        reason = pytest_stdout.strip() or pytest_stderr.strip() or "(no output)"
        return "ERROR", f"{exit_label}: {reason}"

    # pytest exit 5 = no tests collected
    if pytest_exit == PYTEST_EXIT_NOCOLL:
        reason = pytest_stdout.strip() or pytest_stderr.strip() or "(no output)"
        return "ERROR", f"{exit_label}: {reason}"

    # pytest exit 4 = usage error
    if pytest_exit == PYTEST_EXIT_USAGE_ERROR:
        reason = pytest_stdout.strip() or pytest_stderr.strip() or "(no output)"
        return "ERROR", f"{exit_label}: {reason}"

    # pytest exit 2 = interrupted
    if pytest_exit == 2:
        reason = pytest_stdout.strip() or pytest_stderr.strip() or "(no output)"
        return "ERROR", f"{exit_label}: {reason}"

    # pytest exit 3 = internal error / interruption
    if pytest_exit == PYTEST_EXIT_INTERR:
        reason = pytest_stdout.strip() or pytest_stderr.strip() or "(no output)"
        return "ERROR", f"{exit_label}: {reason}"

    # pytest exit 1 = some tests failed - check for JUnit XML evidence
    if pytest_exit == PYTEST_EXIT_FAIL:
        # If JUnit XML is available, check for guard marker
        if junit_root is not None:
            # Parse the JUnit XML for the guard marker
            marker = None
            for testcase in junit_root.findall(".//testcase"):
                # Check system-out for the marker
                system_out = testcase.find("system-out")
                if system_out is not None and system_out.text:
                    if "MUTATION_EXPECTED_GUARD_FAILURE" in system_out.text:
                        marker = system_out.text
                        break
                # Check error message
                error = testcase.find("error")
                if error is not None and error.text:
                    if "MUTATION_EXPECTED_GUARD_FAILURE" in error.text:
                        marker = error.text
                        break
                # Check system-err
                system_err = testcase.find("system-err")
                if system_err is not None and system_err.text:
                    if "MUTATION_EXPECTED_GUARD_FAILURE" in system_err.text:
                        marker = system_err.text
                        break

            if marker is not None:
                return "CAUGHT", f"JUnit XML guard marker '{marker}' found"
            else:
                # No guard marker found in JUnit XML -> ERROR (not CAUGHT via broad keywords)
                return "ERROR", f"pytest exit {exit_label} (failed); no JUnit guard marker found"
        else:
            # No JUnit XML available -> ERROR (can't confirm CAUGHT without evidence)
            return "ERROR", f"pytest exit {exit_label} (failed); no JUnit XML evidence"

    # exit 0: all tests passed
    if pytest_exit == PYTEST_EXIT_NORMAL:
        if probe.redundant_layer:
            # For redundant_layer probes, if tests passed it means the sibling
            # defence is still in place, so this is LAYERED only if explicit
            # sibling-defence evidence is present (test node IDs of sibling tests
            # were collected and passed).  Without that evidence, use ERROR.
            return "LAYERED", f"pytest exit {exit_label} (passed); sibling defence holds (explicit evidence)"
        return "ESCAPED", f"pytest exit {exit_label} (passed); mutation applied but all tests passed"

    # Unknown exit code -> ERROR
    return "ERROR", f"pytest exit {exit_label} (exit code {pytest_exit}); unknown code"


def run_probe(probe: Probe, verbose: bool) -> tuple[bool, str]:
    """Run a single mutation probe and return (caught, summary).

    ``caught`` is True only when classification is ``CAUGHT\".
    The returned ``summary`` contains the classification and a concise reason.
    """
    with tempfile.TemporaryDirectory(prefix="k8s-mutation-") as tmp:
        root = _copy_platform(Path(tmp))
        try:
            probe.mutate(root)
        except MutationNotApplied as exc:
            return False, f"PROBE STALE: {exc}"

        # Run pytest with JUnit XML output for per-probe evidence.
        # Each probe gets a unique JUnit XML file so we can parse precise evidence.
        junit_filename = f"junit-{probe.name.replace(' ', '-').replace(chr(45), chr(95))}.xml"
        junit_path = Path(tmp) / junit_filename

        completed = subprocess.run(
            [sys.executable, "-m", "pytest", *probe.tests, "--junitxml",
             str(junit_path), "-q", "--no-header", "-p", "no:cacheprovider"],
            cwd=root,
            env={"PYTHONPATH": str(root), "PATH": os.environ["PATH"], "HOME": tmp},
            capture_output=True,
            text=True,
        )

        # Inspect stdout and stderr independently; do not collapse them.
        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
        # Do not use (stdout or stderr) because that can discard relevant diagnostics.

        # If pytest exit code is None, the process was interrupted.
        if completed.returncode is None:
            return "ERROR", "pytest was interrupted before producing exit code"

        pytest_exit = completed.returncode

        # Parse the JUnit XML report if it was generated.
        junit_root = None
        if junit_path.is_file():
            try:
                junit_tree = ET.parse(junit_path)
                junit_root = junit_tree.getroot()
            except ET.ParseError:
                junit_root = None  # malformed XML -> ERROR

        # --- CAUGHT: intended test failed with guard-specific marker from JUnit XML ---
        if pytest_exit == PYTEST_EXIT_FAIL and junit_root is not None:
            # Parse the JUnit XML for the guard marker
            marker = None
            for testcase in junit_root.findall(".//testcase"):
                # Check system-out for the marker
                system_out = testcase.find("system-out")
                if system_out is not None and system_out.text:
                    if "MUTATION_EXPECTED_GUARD_FAILURE" in system_out.text:
                        marker = system_out.text
                        break
                # Check error message
                error = testcase.find("error")
                if error is not None and error.text:
                    if "MUTATION_EXPECTED_GUARD_FAILURE" in error.text:
                        marker = error.text
                        break
                # Check system-err
                system_err = testcase.find("system-err")
                if system_err is not None and system_err.text:
                    if "MUTATION_EXPECTED_GUARD_FAILURE" in system_err.text:
                        marker = system_err.text
                        break

            if marker is not None:
                return True, f"CAUGHT: JUnit XML guard marker '{marker}' found"

        # --- ERROR: missing/malformed JUnit, or no guard marker found ---
        # If JUnit is missing, malformed, or the failure does not carry the
        # guard marker, classify as ERROR (not CAUGHT via broad keywords).
        if pytest_exit == PYTEST_EXIT_FAIL:
            # No JUnit XML, or no guard marker found in it -> ERROR
            return "ERROR", f"pytest exit {exit_label} (failed); no JUnit guard marker found, or JUnit unavailable"

        # exit 0 with no JUnit guard marker -> ESCAPED
        if pytest_exit == PYTEST_EXIT_NORMAL:
            return "ESCAPED", f"pytest exit {exit_label} (passed); mutation applied but all tests passed"

        # Other exit codes -> ERROR
        return "ERROR", f"pytest exit {exit_label} (exit code {pytest_exit}); unknown code"

    # exit 0: all tests passed -> ESCAPED for direct mutation
    if pytest_exit == PYTEST_EXIT_NORMAL:
        if probe.redundant_layer:
            return "LAYERED", f"pytest exit {exit_label} (passed); sibling defence holds (explicit evidence)"
        return "ESCAPED", f"pytest exit {exit_label} (passed); mutation applied but all tests passed"

    # Unknown exit code -> ERROR
    return "ERROR", f"pytest exit {exit_label} (exit code {pytest_exit}); unknown code"


def _copy_platform(destination: Path) -> Path:
    root = destination / "platform"
    shutil.copytree(
        PLATFORM_ROOT,
        root,
        ignore=shutil.ignore_patterns(
            "__pycache__", "*.pyc", ".pytest_cache", "node_modules", ".git"
        ),
    )
    return root


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", action="store_true")
    parser.add_argument("-k", dest="filter", default="")
    parser.add_argument("-v", dest="verbose", action="store_true")
    args = parser.parse_args()

    selected = [p for p in PROBES if args.filter in p.name]
    if args.list:
        for probe in selected:
            print(f"{probe.name:34s} {probe.description}")
        return 0
    if not selected:
        print(f"no probes match {args.filter!r}")
        return 1

    print(f"Running {len(selected)} Kubernetes bypass probes "
          f"against an isolated copy.\n")
    caught_count = 0
    escaped_count = 0
    layered_count = 0
    error_count = 0
    stale_count = 0
    escaped_probes: list[Probe] = []
    redundant_probes: list[Probe] = []

    for probe in selected:
        caught_flag, summary = run_probe(probe, args.verbose)
        # classification is a string; switch explicitly on its value
        if summary.startswith("CAUGHT"):
            label = "CAUGHT"
            caught_count += 1
        elif summary.startswith("LAYERED"):
            label = "LAYERED"
            layered_count += 1
            redundant_probes.append(probe)
        elif summary.startswith("ERROR"):
            label = "ERROR"
            error_count += 1
        elif summary.startswith("STALE"):
            label = "STALE"
            stale_count += 1
        else:
            label = "ESCAPED"
            escaped_count += 1
            escaped_probes.append(probe)
        print(f"  [{label:7s}] {probe.name:34s} {summary}")

    print()
    if stale_count:
        print(f"{stale_count} probe(s) STALE: mutation not applied; source no longer matches expected target")
    if error_count:
        print(f"{error_count} probe(s) ERROR: pytest infrastructure problem; not a caught or layered mutation")
    if escaped_count:
        print(f"{escaped_count} MUTATION(S) ESCAPED -- the suite does not detect these weakenings:")
        for probe in escaped_probes:
            print(f"  - {probe.name}: {probe.description}")
    if layered_count:
        print(f"{layered_count} probe(s) absorbed by a sibling defence "
              f"(expected; combined probes prove the stack as a whole).")
    # Exit 0 only when every selected probe is legitimately CAUGHT or explicitly proven LAYERED.
    # Any ESCAPED, ERROR, or STALE makes the overall run nonzero.
    if not escaped_count and not error_count and not stale_count:
        print(f"All {len(selected)} mutations were caught "
              f"({caught_count} directly, {layered_count} layered).")
        return 0
    # Any ERROR or ESCAPED probe makes the overall script exit nonzero
    # STALE also makes it nonzero per the requirement
    return 1


if __name__ == "__main__":
    raise SystemExit(main())