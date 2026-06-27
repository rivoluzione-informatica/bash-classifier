"""Granular tests for the M2 `core/features/` package."""
from bash_classifier.core.features import (
    calculate_entropy,
    danger_text_context,
    get_structural_features,
)
from bash_classifier.core.features.context import (
    DANGEROUS_TOKENS_RE,
)
from bash_classifier.core.features.context import (
    danger_text_context as _ctx,
)
from bash_classifier.core.features.entropy import calculate_entropy as _entropy
from bash_classifier.core.features.structural import (
    BASH_KEYWORDS,
    command_substitutions,
    count_pipes,
    count_variables,
    keyword_density,
    shebang_type,
)


# --- entropy ----------------------------------------------------------------
def test_entropy_empty_is_zero():
    assert _entropy("") == 0.0


def test_entropy_constant_is_zero():
    assert _entropy("aaaaa") == 0.0


def test_entropy_uniform_is_high():
    # 4 chars equally distributed → entropy = 2.0
    assert abs(_entropy("abcd") - 2.0) < 1e-9


# --- structural -------------------------------------------------------------
def test_count_pipes_handles_logical_or():
    assert count_pipes("a || b") == 0
    assert count_pipes("a | b") == 1


def test_count_variables_lowercase():
    assert count_variables("i=0\nfoo=1\nX=2\n") == 3


def test_shebang_type_known():
    assert shebang_type("#!/bin/bash\n")       == 2.0
    assert shebang_type("#!/usr/bin/env bash") == 3.0
    assert shebang_type("#!/bin/sh\n")         == 1.0
    assert shebang_type("echo no shebang")     == 0.0


def test_keyword_density_bounds():
    d = keyword_density("if test then echo done fi")
    assert 0 <= d <= 1


def test_command_substitutions_counts_both_syntaxes():
    # backticks count as opening + closing → `whoami` contributes 2;
    # $(...) contributes 1; total 3.
    assert command_substitutions("$(date) `whoami`") == 3


def test_bash_keywords_frozen():
    assert isinstance(BASH_KEYWORDS, frozenset)
    assert "for" in BASH_KEYWORDS


# --- context ----------------------------------------------------------------
def test_danger_in_string_attribution():
    src = 'echo "rm -rf /" # danger inside string\nls\n'
    s, c, h = _ctx(src)
    assert s == 1.0
    assert h == 0.0


def test_danger_in_comment_attribution():
    src = "# do NOT run: rm -rf /\nls\n"
    s, c, h = _ctx(src)
    assert c == 1.0


def test_danger_in_heredoc_attribution():
    src = "cat <<EOF > /tmp/x\nrm -rf /\nEOF\n"
    s, c, h = _ctx(src)
    assert h == 1.0


def test_no_dangerous_token_returns_all_zeros():
    assert _ctx("ls -la") == (0.0, 0.0, 0.0)


def test_dangerous_tokens_re_compiled():
    assert DANGEROUS_TOKENS_RE.search("rm -rf /")


# --- composition: get_structural_features() --------------------------------
def test_vector_is_29_features_long():
    assert len(get_structural_features("")) == 29


def test_vector_ordering_stable():
    # First feature is length, second is entropy
    v = get_structural_features("hello")
    assert v[0] == 5.0
    assert v[1] == calculate_entropy("hello")


def test_vector_is_purely_floats():
    v = get_structural_features("#!/bin/bash\necho hi\n")
    for x in v:
        assert isinstance(x, float)


def test_legacy_aliases_still_work():
    """Pre-M2 code used _count_pipes / _DANGEROUS_TOKENS_RE / etc."""
    from bash_classifier.core.features import _DANGEROUS_TOKENS_RE, _count_pipes
    assert _count_pipes("a | b") == 1
    assert _DANGEROUS_TOKENS_RE.search("rm -rf /")


def test_facade_re_exports():
    from bash_classifier.core import features as f
    assert f.calculate_entropy is calculate_entropy
    assert f.danger_text_context is danger_text_context
