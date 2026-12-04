"""Bounded-context modules (modular monolith).

Each sub-package is one business area with hexagonal internals
(domain / application / adapters). Other code may only import a module
through its ``module.py`` public API. See CLAUDE.md here.
"""
