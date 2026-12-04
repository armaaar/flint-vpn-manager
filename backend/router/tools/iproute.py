"""Compatibility alias — moved to ``shared.router.tools.iproute``.

Aliased in sys.modules so ``patch("router.tools.iproute...")`` and old imports
hit the very same module object. Removed once all callers migrate.
"""
import sys

from shared.router.tools import iproute as _moved

sys.modules[__name__] = _moved
