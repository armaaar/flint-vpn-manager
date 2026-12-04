"""Compatibility alias — moved to ``shared.router.tools.uci``.

Aliased in sys.modules so ``patch("router.tools.uci...")`` and old imports
hit the very same module object. Removed once all callers migrate.
"""
import sys

from shared.router.tools import uci as _moved

sys.modules[__name__] = _moved
