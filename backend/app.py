"""Flint VPN Manager — entry point.

Run: python backend/app.py — http://localhost:5000 (or <host-ip>:5000 on the LAN).
All wiring lives in ``bootstrap.py``.
"""

from bootstrap import LOG_DIR, create_app, start_sops_auto_unlock  # noqa: F401  (LOG_DIR: tests)

app = create_app()

if __name__ == "__main__":
    start_sops_auto_unlock(app)
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)
