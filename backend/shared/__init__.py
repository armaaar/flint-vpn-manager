"""Shared kernel: technical plumbing every module may use.

Router SSH transport + CLI tool wrappers, router-resource coordinators,
background-job base, module protocol. Holds no business rules and must
never import from ``modules`` or the legacy packages. See CLAUDE.md here.
"""
