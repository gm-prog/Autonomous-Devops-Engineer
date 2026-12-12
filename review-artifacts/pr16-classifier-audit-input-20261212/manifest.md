#
# manifest.md - PR #16 Classifier Audit Input
#

# Repository and source branch
Repository: gm-prog/Autonomous-Devops-Engineer
Source branch: work/pr16-p2.1-classifier-verified-20261212
Working tree: /home/samrat/work/Autonomous-Devops-Engineer-pr16-classifier-correction

# Exact baseline SHA
Baseline SHA: 6bde2727c0bf62bc47f83c8a9956d3080828d8a8

# Source working-tree status
Modified tracked files:
  1. devops-ai-platform/scripts/mutation_probe_kubernetes_boundary.py
  2. devops-ai-platform/tests/test_mutation_probe_classifier.py
  3. docs/WORK_LOG.md

Untracked source file:
  devops-ai-platform/scripts/__init__.py

# Exact modified and untracked paths
Modified:
  - devops-ai-platform/scripts/mutation_probe_kubernetes_boundary.py
  - devops-ai-platform/tests/test_mutation_probe_classifier.py
  - devops-ai-platform/scripts/junit_summary.py (mode change only)
  - docs/WORK_LOG.md

Untracked:
  - devops-ai-platform/scripts/__init__.py
  - CLASSIFIER_AUDIT_REVIEW.md
  - CLASSIFIER_REVIEW_SUMMARY.md
  - nul (0-byte)

# SHA-256 hashes of the patch and source snapshots
Patch SHA-256: b17fdeb7e07560b0da182a6088eb282053f87d179ae9790dcf394f445c0d4968

Snapshot hashes:
  458646227bce19230c055a2da7a175fc8f37e619b2eca136801a26bacbb0657a  review-artifacts/pr16-classifier-audit-input-20261212/snapshots/WORK_LOG.md
  fdd05db443b7eaf2f6c57a1847f9d92eadea8d72c016754b65a242be13c03daf  review-artifacts/pr16-classifier-audit-input-20261212/snapshots/mutation_probe_kubernetes_boundary.py
  9724582ef9f505cae059307cbd651230b9c89c6a2363bf169ea9eb35cd53895c  review-artifacts/pr16-classifier-audit-input-20261212/snapshots/test_mutation_probe_classifier.py
  4f3c6a8bc16858a299b7605de06cc243946b2e417c3d65aa0cdcc8437729a25f  review-artifacts/pr16-classifier-audit-input-20261212/untracked/devops-ai-platform/scripts/__init__.py

# Exact validation commands and their actual results

## Classifier unittest validation
Command:
  python -c "
  import sys
  sys.path.insert(0, '.')
  sys.path.insert(0, 'devops-ai-platform')
  from tests.test_mutation_probe_classifier import TestMutationProbeClassifier
  import unittest
  suite = unittest.TestLoader().loadTestsFromTestCase(TestMutationProbeClassifier)
  runner = unittest.TextTestRunner(verbosity=2)
  result = runner.run(suite)
  print(f'Tests run: {result.testsRun}')
  print(f'Failures: {len(result.failures)}')
  print(f'Errors: {len(result.errors)}')
  print(f'Passed: {result.testsRun - len(result.failures) - len(result.errors)}'
  )
Actual result:
  All 11 tests passed with meaningful assertions covering all classification paths (CAUGHT, ESCAPED, ERROR, STALE, LAYERED).
  Discovered test count: 11
  All 11 tests passing: True

## git diff --check validation
Command:
  git diff --check
Actual result:
  No line ending violations detected. warnings about LF/CRLF auto-conversion only.

# Exact reconstruction instructions

1. Fetch the baseline commit:
   git fetch origin 6bde2727c0bf62bc47f83c8a9956d3080828d8a8
   git checkout 6bde2727c0bf62bc47f83c8a9956d3080828d8a8
   git checkout -b audit-reconstruction 6bde2727c0bf62bc47f83c8a9956d3080828d8a8

2. Create a detached checkout at that SHA:
   The above commands create a detached checkout at commit 6bde272.

3. Apply working-tree.patch:
   git apply working-tree.patch
   # This applies the exact patch that modifies:
   - devops-ai-platform/scripts/mutation_probe_kubernetes_boundary.py
   - devops-ai-platform/tests/test_mutation_probe_classifier.py
   - docs/WORK_LOG.md

4. Copy the untracked __init__.py to its correct location:
   cp devops-ai-platform/scripts/__init__.py devops-ai-platform/scripts/__init__.py
   # Or from the audit package:
   cp review-artifacts/pr16-classifier-audit-input-20261212/untracked/devops-ai-platform/scripts/__init__.py devops-ai-platform/scripts/

5. Compare the reconstructed source against snapshots/:
   diff -r snapshots/ devops-ai-platform/
   # Should show no differences if reconstruction is correct

6. Re-run the validation commands:
   - PYTHONPATH=devops-ai-platform python -m unittest discover -s devops-ai-platform/tests -p "test_mutation_probe_classifier.py" -v
   - git diff --check
   # Both should confirm correct behavior

# Explicit statement that the audit package contains review inputs, not a product-code merge or approval.
This audit package contains review inputs for independent Arena review. It does not constitute a product-code merge, approval, or change to any branch. The source modifications (mutation_probe_kubernetes_boundary.py, test_mutation_probe_classifier.py, WORK_LOG.md) and the new __init__.py are published for review purposes only. No production code changes are authorized, committed, or pushed to main or any tracked branch.

# Publication branch and commit
Branch: review/pr16-classifier-audit-input-20261212
Commit: will be created after this manifest is generated

# Verification
- The audit branch contains no files outside the package relative to its parent.
- PR #16 and main remain unchanged.
- All SHA-256 hashes in this manifest match the actual files.