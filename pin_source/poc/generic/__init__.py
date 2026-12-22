"""Family-agnostic investigation path.

Router second path: every packet can run here. A family adapter supplies the
spec (questions, parsers, coverage sources, ladder). The planner never sees
row text — only the normalized alert closure and the spec.
"""

from poc.generic.pipeline import run_generic
from poc.generic.router import route

__all__ = ["run_generic", "route"]
