"""POST /api/proton/login and /api/proton/2fa."""

import logging

import pytest

from modules.vpn_routing.application.proton_login import (
    BadCredentialsError, LoginStep, ProtonUnavailableError, TwoFactorError,
)

CREDS = {"username": "alice", "password": "pw-secret"}


@pytest.fixture
def proton(mock_registry):
    return mock_registry.service.proton


@pytest.mark.parametrize("status", ["logged_in", "twofa_required"])
def test_login_status(client, proton, status):
    proton.sign_in.return_value = LoginStep(status)
    resp = client.post("/api/proton/login", json=CREDS)
    assert (resp.status_code, resp.json) == (200, {"status": status})
    proton.sign_in.assert_called_once_with("alice", "pw-secret", None)


def test_login_captcha_then_retry_with_token(client, proton):
    proton.sign_in.return_value = LoginStep("captcha_required", "https://verify.proton.me/?x", "tok")
    resp = client.post("/api/proton/login", json=CREDS)
    assert resp.json == {"status": "captcha_required", "captcha_token": "tok",
                         "captcha_url": "https://verify.proton.me/?x"}
    client.post("/api/proton/login", json={**CREDS, "captcha_token": "tok"})
    proton.sign_in.assert_called_with("alice", "pw-secret", "tok")


@pytest.mark.parametrize("body", [{}, [], {"username": "alice"}, {"password": "x"},
                                  {"username": " ", "password": "x"},
                                  {"username": "alice", "password": 5}])
def test_login_missing_fields(client, proton, body):
    assert client.post("/api/proton/login", json=body).status_code == 400
    proton.sign_in.assert_not_called()


@pytest.mark.parametrize("error,code", [(BadCredentialsError("bad"), 401),
                                        (ProtonUnavailableError("down"), 502)])
def test_login_errors(client, proton, error, code):
    proton.sign_in.side_effect = error
    resp = client.post("/api/proton/login", json=CREDS)
    assert (resp.status_code, resp.json) == (code, {"error": str(error)})


def test_2fa_ok_strips_spaces(client, proton):
    proton.sign_in_2fa.return_value = LoginStep("logged_in")
    resp = client.post("/api/proton/2fa", json={"code": " 123 456 "})
    assert (resp.status_code, resp.json) == (200, {"status": "logged_in"})
    proton.sign_in_2fa.assert_called_once_with("123456")


def test_2fa_missing_code(client):
    assert client.post("/api/proton/2fa", json={}).status_code == 400


@pytest.mark.parametrize("restart", [True, False])
def test_2fa_refused(client, proton, restart):
    proton.sign_in_2fa.side_effect = TwoFactorError("wrong", restart=restart)
    resp = client.post("/api/proton/2fa", json={"code": "1"})
    assert (resp.status_code, resp.json) == (401, {"error": "wrong", "restart": restart})


def test_2fa_unavailable(client, proton):
    proton.sign_in_2fa.side_effect = ProtonUnavailableError("down")
    assert client.post("/api/proton/2fa", json={"code": "1"}).status_code == 502


@pytest.mark.parametrize("path,body", [("login", CREDS), ("2fa", {"code": "1"})])
def test_locked(locked_client, path, body):
    assert locked_client.post(f"/api/proton/{path}", json=body).status_code == 401


def test_secrets_are_not_logged(client, proton, caplog):
    proton.sign_in.return_value = LoginStep("captcha_required", "https://verify/?tok-secret", "tok-secret")
    with caplog.at_level(logging.DEBUG):
        client.post("/api/proton/login", json=CREDS)
    assert "secret" not in caplog.text
