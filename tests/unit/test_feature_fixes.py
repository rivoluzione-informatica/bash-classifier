"""P11 feature-extraction bug fixes."""
from bash_classifier.core.features import (
    _count_pipes,
    _count_variables,
    _danger_text_context,
)


# --- _count_pipes ----------------------------------------------------------
def test_count_pipes_no_pipe():
    assert _count_pipes("echo hi") == 0


def test_count_pipes_single_pipe():
    assert _count_pipes("a | b") == 1


def test_count_pipes_logical_or_is_zero():
    """`a || b` is a logical OR — contains zero pipes."""
    assert _count_pipes("a || b") == 0


def test_count_pipes_mixed():
    """`a | b || c | d`: two pipes, one ||."""
    assert _count_pipes("a | b || c | d") == 2


def test_count_pipes_ignores_stderr_redirect():
    assert _count_pipes("foo >& bar") == 0


# --- _count_variables ------------------------------------------------------
def test_count_variables_lowercase():
    assert _count_variables("i=0\nfoo=bar\n") == 2


def test_count_variables_short_names():
    assert _count_variables("x=1\nXY=2\n") == 2


def test_count_variables_uppercase_still_works():
    assert _count_variables("PATH=/usr/bin\nFOO=bar\n") == 2


def test_count_variables_ignores_comparison():
    """`x == y` is not an assignment."""
    assert _count_variables("if [ $x == 1 ]; then :; fi") == 0


# --- danger_in_heredoc with lowercase delimiter ---------------------------
def test_danger_in_heredoc_lowercase_delim():
    """`<<eof` (lowercase) is legal bash. Previously the regex required
    uppercase, so the dangerous body wasn't detected as heredoc-context."""
    src = (
        "#!/bin/bash\n"
        "cat <<eof > /tmp/x\n"
        "rm -rf /\n"
        "eof\n"
    )
    s, c, h = _danger_text_context(src)
    assert h == 1.0, f"expected danger fully in heredoc; got string={s} comment={c} heredoc={h}"


def test_danger_in_heredoc_quoted_opener():
    """`<<'EOF'` opener (closer is bare EOF)."""
    src = (
        "#!/bin/bash\n"
        "cat <<'EOF' > /tmp/x\n"
        "rm -rf /\n"
        "EOF\n"
    )
    s, c, h = _danger_text_context(src)
    assert h == 1.0


def test_no_heredoc_no_attribution():
    src = "rm -rf /tmp/foo\n"
    s, c, h = _danger_text_context(src)
    assert h == 0.0
