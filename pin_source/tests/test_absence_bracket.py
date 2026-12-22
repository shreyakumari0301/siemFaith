"""Absence is licensed by the collection period, not by nearby auth rows."""

from datetime import datetime, timedelta, timezone

from poc.absence_bracket import absence_licensed

START = datetime(2018, 8, 20, 14, 24, 9, tzinfo=timezone.utc)
END = datetime(2018, 8, 20, 15, 24, 17, tzinfo=timezone.utc)
HOST = "mars.i-08e52f8b5a034012d"


def _period(opened: datetime, closed: datetime) -> dict:
    return {
        "collection_period": [
            {
                "source": "linux_secure",
                "host": HOST,
                "collected_from": opened.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                "collected_to": closed.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            }
        ]
    }


def test_silence_inside_a_covered_period_licenses_absence():
    meta = _period(START - timedelta(minutes=30), END + timedelta(minutes=3))
    assert absence_licensed([], host=HOST, src_ip="167.114.13.150", start=START, end=END, meta=meta)


def test_nearby_rows_without_a_period_do_not_license():
    logs = [
        {
            "timestamp": (START - timedelta(minutes=10)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "host": HOST,
            "sourcetype": "linux_secure",
            "event_message": "Aug 20 14:14:09 h sshd[1]: Invalid user a from 1.2.3.4",
        }
    ]
    assert (
        absence_licensed(
            logs, host=HOST, src_ip="167.114.13.150", start=START, end=END, meta={}
        )
        is False
    )


def test_window_past_the_collected_end_is_not_licensed():
    meta = _period(START - timedelta(hours=1), END - timedelta(minutes=10))
    assert (
        absence_licensed([], host=HOST, src_ip="167.114.13.150", start=START, end=END, meta=meta)
        is False
    )


def test_a_recorded_outage_blocks_the_period():
    meta = _period(START - timedelta(minutes=30), END + timedelta(minutes=3))
    meta["coverage"] = "incomplete"
    meta["coverage_incomplete"] = True
    assert (
        absence_licensed([], host=HOST, src_ip="167.114.13.150", start=START, end=END, meta=meta)
        is False
    )
