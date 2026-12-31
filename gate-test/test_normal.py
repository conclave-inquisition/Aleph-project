from datetime import date


def is_event_day(today):
    return date(2027, 3, 1) <= today <= date(2027, 3, 7)


def test_event_day():
    assert is_event_day(date(2027, 3, 2))
    assert not is_event_day(date(2027, 4, 1))
