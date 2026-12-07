from common.timeutil import now_utc, window_start


def test_window_alignment():
    assert window_start(1765000013.7) == 1765000010.0
    assert window_start(1765000010.0) == 1765000010.0
    assert window_start(1765000019.999) == 1765000010.0


def test_now_utc_is_float_epoch():
    assert isinstance(now_utc(), float)
    assert now_utc() > 1.7e9
