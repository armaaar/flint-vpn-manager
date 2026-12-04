"""Compatibility alias — moved to ``shared.router.coordination.tunnel_ids``."""
import sys

from shared.router.coordination import tunnel_ids as _moved

sys.modules[__name__] = _moved
