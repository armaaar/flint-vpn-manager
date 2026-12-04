"""Compatibility alias — moved to ``shared.router.tools.ipset``.

Aliased in sys.modules so ``patch("router.tools.ipset...")`` and old imports
hit the very same module object. Removed once all callers migrate.
"""
import sys

from shared.router.tools import ipset as _moved

sys.modules[__name__] = _moved
