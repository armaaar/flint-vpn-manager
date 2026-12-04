"""Compatibility alias — moved to ``shared.router.tools.wg_show``.

Aliased in sys.modules so ``patch("router.tools.wg_show...")`` and old imports
hit the very same module object. Removed once all callers migrate.
"""
import sys

from shared.router.tools import wg_show as _moved

sys.modules[__name__] = _moved
