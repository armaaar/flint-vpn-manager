"""Activity — per-device DNS, connection and usage history.

The router buffers query/connection logs in a bounded spool; the app pulls
the chunks over SSH, attributes them to devices/groups/networks, stores
them forever in DuckDB and serves summaries per network, group or device.
Public API: ``module.py``. Rules: ``CLAUDE.md`` here.
"""
