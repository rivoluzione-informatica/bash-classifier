from bash_classifier.core.features import calculate_entropy, get_structural_features


def test_calculate_entropy_empty():
    assert calculate_entropy("") == 0.0

def test_calculate_entropy_uniform():
    # A string with only one character has 0 entropy
    assert calculate_entropy("aaaaa") == 0.0

def test_structural_features_length():
    content = "#!/bin/bash\necho hello"
    features = get_structural_features(content)
    assert features[0] == len(content)
    assert features[2] == 1 # one newline
