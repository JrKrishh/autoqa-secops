"""Session creation and management for the AutoQA + SecOps Agent system.

Creates sessions with unique UUID v4 identifiers and persists metadata
via the Test Memory interface.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from autoqa_secops.models import Session, TargetInput, TaskStatus


def create_session(target: TargetInput) -> Session:
    """Create a new test session for the given target.

    Generates a unique session ID (UUID v4), sets the initial status to PENDING,
    and records the current UTC timestamp. Persists session metadata via the
    Test Memory interface (placeholder until Task 6.1 wires up the real store).

    Args:
        target: Validated target input describing the application under test.

    Returns:
        A new Session instance ready for strategy generation.
    """
    session = Session(
        session_id=str(uuid.uuid4()),
        target=target,
        created_at=datetime.now(timezone.utc),
        status=TaskStatus.PENDING,
    )

    # Persist session metadata via Test Memory interface.
    # The actual implementation will be wired up in Task 6.1.
    _persist_session_to_memory(session)

    return session


def _persist_session_to_memory(session: Session) -> None:
    """Placeholder for Test Memory persistence.

    This function will be replaced with a real call to
    ``TestMemory.store_session()`` once the memory module is implemented
    in Task 6.1.
    """
    # TODO: Replace with real Test Memory call (Task 6.1)
    pass
