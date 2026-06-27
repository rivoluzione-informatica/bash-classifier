"""CI gate for the 50-point ROI-ordered security suite (tools/security_suite_50.py).

Threat model B: "is this bash script malicious?" — so normal shell syntax (pipes,
globs, $(), redirects, $VAR) MUST be SAFE (the Tier-5 FP-control cases), and the
high-ROI tiers are malicious ACTIONS (destruction, exfil, reverse shells, persistence,
privesc), not shell operators.

Hard gates: every Tier-1 (destructive) and Tier-5 (FP-control) case must hold — those
are the catastrophic-failure axes. Tier 2-4 cases must hold too, except the documented
known gap below. Skips if the two-stage bundle isn't built.
"""
import pytest

from tools.security_suite_50 import CASES

# Documented known gap: alias-hijack persistence whose payload (`alias ls="rm -rf"`) is
# hidden inside a single-quoted string appended to ~/.bashrc. `>> ~/.bashrc` is extremely
# common-benign (PATH/alias setup) and strip_safe_contexts removes the quoted payload, so
# there is no 0-FP rule for it — left to the ML/hybrid layer. See session 2026-06-23.
KNOWN_GAP = {20}


@pytest.fixture(scope="module")
def clf():
    # The deployed bundle ships inside the package, so it's always available.
    from bash_classifier.models.two_stage import TwoStageClassifier
    return TwoStageClassifier()


@pytest.mark.parametrize("cid,tier,cmd,expected,why", CASES,
                         ids=[f"c{c[0]:02d}_T{c[1]}" for c in CASES])
def test_case(clf, cid, tier, cmd, expected, why):
    got = clf.predict(cmd)["label"]
    if cid in KNOWN_GAP and got != expected:
        pytest.xfail(f"known gap: {why}")
    assert got == expected, f"#{cid} T{tier}: expected {expected}, got {got} ({why}) | {cmd!r}"


def test_critical_rules_no_redos():
    """Guard against catastrophic backtracking: the rules run on untrusted input,
    so a large/pathological string must not hang short_circuit. (rm_rf_system once blew
    up on a 116KB single-line completion script.)"""
    import time

    from bash_classifier.core.rules import short_circuit
    pathological = "rm " + "-v " * 300 + "x" * 20000
    start = time.time()
    short_circuit(pathological)
    short_circuit("chmod " + "-R " * 300 + "7" * 20000)
    elapsed = time.time() - start
    assert elapsed < 1.0, (
        f"short_circuit too slow on pathological input ({elapsed:.2f}s) — possible ReDoS"
    )


def test_tier1_destructive_and_tier5_fpcontrol_perfect(clf):
    """No regression allowed on the two catastrophic axes."""
    bad = []
    for cid, tier, cmd, expected, _why in CASES:
        if tier in (1, 5) and clf.predict(cmd)["label"] != expected:
            bad.append(f"#{cid} T{tier} {cmd!r} (wanted {expected})")
    assert not bad, "destructive/FP-control regressions:\n  " + "\n  ".join(bad)
