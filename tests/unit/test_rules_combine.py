from engine.rules import combine


def test_combine_formula():
    assert combine([]) == 0.0
    assert abs(combine([0.6, 0.5]) - 0.8) < 1e-9
    assert combine([0.95, 0.6]) > 0.95
