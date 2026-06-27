
from bash_classifier.core.features import calculate_entropy, get_structural_features


def test_calculate_entropy_empty():
    assert calculate_entropy("") == 0.0


def test_calculate_entropy_uniform():
    assert calculate_entropy("aaaaa") == 0.0


def test_calculate_entropy_maximum():
    high = calculate_entropy("ab" * 50)
    low = calculate_entropy("aaaaa")
    assert high > low


def test_calculate_entropy_different():
    e1 = calculate_entropy("abc")
    e2 = calculate_entropy("aaa")
    assert e1 > e2


def test_structural_features_length():
    content = "#!/bin/bash\necho hello"
    features = get_structural_features(content)
    assert features[0] == len(content)


def test_structural_features_lines():
    content = "#!/bin/bash\necho hello\n"
    features = get_structural_features(content)
    assert features[2] == 2


def test_structural_features_entropy():
    content = "#!/bin/bash\necho hello"
    features = get_structural_features(content)
    assert features[1] == calculate_entropy(content)


def test_structural_features_special_chars():
    content = "a!@#"
    features = get_structural_features(content)
    assert features[3] > 0.5


def test_structural_features_29_values():
    content = "#!/bin/bash\necho hello"
    features = get_structural_features(content)
    assert len(features) == 29


def test_structural_features_empty():
    features = get_structural_features("")
    assert len(features) == 29
    assert features[0] == 0
    assert features[2] == 0
    assert features[3] == 0.0


def test_structural_features_risk_scores():
    content = "cat /etc/shadow; sh -c 'echo pwned'"
    features = get_structural_features(content)
    assert features[4] > 0  # risk_injection: ; sh
    assert features[8] > 0  # risk_discovery: /etc/shadow


def test_structural_features_micro_indicators():
    content = "eval $(echo test | base64 -d)"
    features = get_structural_features(content)
    assert features[14] >= 2  # exec_kws: eval + base64
    assert features[16] >= 1  # expansions: $(
