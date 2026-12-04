"""Compatibility alias — moved to ``shared.router.tools.service_ctl``.

Aliased in sys.modules so ``patch("router.tools.service_ctl...")`` and old imports
hit the very same module object. Removed once all callers migrate.
"""
import sys

from shared.router.tools import service_ctl as _moved

sys.modules[__name__] = _moved
