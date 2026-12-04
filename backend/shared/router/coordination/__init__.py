"""Coordinators for router resources that several modules touch.

Modules never poke a shared router resource (uci staging, tunnel IDs,
dnsmasq instances, firewall reloads/includes) directly — they go through
the coordinator here, which serialises, rate-limits and keeps one owner
per artifact. See backend/shared/CLAUDE.md.
"""
