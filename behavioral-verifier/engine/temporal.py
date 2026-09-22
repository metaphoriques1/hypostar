from .models import Evidence
from .normalize import timestamp_key


def current_state(records: list[Evidence]) -> list[Evidence]:
    return sorted(records, key=lambda item: (timestamp_key(item.timestamp), item.id))
