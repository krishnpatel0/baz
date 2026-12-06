"""Attack-surface inventory and coverage-matrix tools."""

from baz.tools.surface.tools import (
    coverage_matrix,
    list_surfaces,
    record_surface,
    set_host_tier,
    set_program_scope,
    update_lead,
)


__all__ = [
    "coverage_matrix",
    "list_surfaces",
    "record_surface",
    "set_host_tier",
    "set_program_scope",
    "update_lead",
]
