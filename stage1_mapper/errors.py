class Stage1Error(Exception):
    """Base exception for Stage-1 mapper."""


class SafetyGateError(Stage1Error):
    """Raised when a URL is outside the explicit allowlist."""


class AuthMarkerTimeout(Stage1Error):
    """Raised when no successful authentication marker is observed."""


class SnapshotError(Stage1Error):
    """Raised when the browser state cannot be captured."""
