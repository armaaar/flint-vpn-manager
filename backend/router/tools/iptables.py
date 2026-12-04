"""Compatibility alias — moved to ``shared.router.tools.iptables``.

Aliased in sys.modules so ``patch("router.tools.iptables...")`` and old imports
hit the very same module object. Removed once all callers migrate.
"""
import sys

from shared.router.tools import iptables as _moved

sys.modules[__name__] = _moved
