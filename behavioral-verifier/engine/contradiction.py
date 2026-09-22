from .models import Evidence
from .temporal import current_state


def resolve(records: list[Evidence]) -> tuple[list[Evidence], list[str]]:
    ordered = current_state(records)
    latest = ordered[-1:] if ordered else []
    notes = []
    if len(ordered) > 1:
        notes.append("Evidence sorted by timestamp; newest record controls current state")
    if latest and latest[0].revoked:
        notes.append("Current verification state is REVOKED")
    return latest, notes
