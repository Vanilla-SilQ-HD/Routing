"""Shared exception hierarchy for Routing tools."""


class RoutingError(Exception):
    """Base class for expected, user-facing Routing failures."""


class BuildError(RoutingError):
    """A rule set could not be built or validated."""
