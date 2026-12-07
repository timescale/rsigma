from datetime import UTC, datetime

from sigma.collection import SigmaCollection
from sigma.matching import Event, EventLogSource


def rule(line, logsource="product: windows"):
    return f"""title: T
logsource: {{{logsource}}}
detection:
    selection:
        {line}
    condition: selection
"""


def make_event(data, *, logsource=None, timestamp=None):
    return Event(
        timestamp or datetime(2025, 1, 1, tzinfo=UTC),
        logsource or EventLogSource(product="windows"),
        data,
    )


def matcher(yaml, **kwargs):
    from sigma.backends.rsigma.matching import RSigmaMatcher

    return RSigmaMatcher(SigmaCollection.from_yaml(yaml), **kwargs)
