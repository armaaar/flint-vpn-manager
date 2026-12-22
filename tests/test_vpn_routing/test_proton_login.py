"""ProtonAPI.sign_in / sign_in_2fa against a fake library session."""

import logging
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from proton.session.exceptions import (
    ProtonAPIAuthenticationNeeded, ProtonAPIError, ProtonAPIHumanVerificationNeeded,
    ProtonAPINotReachable,
)

from modules.vpn_routing.adapters.outbound.proton_api import ProtonAPI
from modules.vpn_routing.application.proton_login import (
    BadCredentialsError, ProtonUnavailableError, TwoFactorError,
)


def _captcha(methods=("captcha",), token="tok/1", key="HumanVerificationMethods"):
    return ProtonAPIHumanVerificationNeeded(422, {}, {
        "Code": 9001, "Error": "Human verification",
        "Details": {"HumanVerificationToken": token, key: list(methods)}})


@pytest.fixture
def session():
    s = MagicMock(authenticated=True, needs_twofa=False, loaded=False)
    s.async_authenticate = AsyncMock(return_value=True)
    s.async_validate_2fa_code = AsyncMock(return_value=True)
    s.fetch_session_data = AsyncMock()
    return s


@pytest.fixture
def api(session):
    with patch("modules.vpn_routing.adapters.outbound.proton_api.ProtonVPNAPI") as cls:
        for name in ("login", "submit_2fa_code", "logout"):
            getattr(cls.return_value, name).__name__ = name   # sync_wrapper reads it
        cls.return_value.is_user_logged_in.return_value = False
        holder = cls.return_value._session_holder
        holder.session = session
        holder.get_session_for.return_value = session
        yield ProtonAPI()


def test_login_loads_session_data(api, session):
    assert api.sign_in("alice", "pw").as_dict() == {"status": "logged_in"}
    session.async_authenticate.assert_awaited_once_with("alice", "pw", additional_headers=None)
    session.fetch_session_data.assert_awaited_once()


def test_login_needs_2fa(api, session):
    session.needs_twofa = True
    assert api.sign_in("alice", "pw").status == "twofa_required"
    session.fetch_session_data.assert_not_awaited()


def test_bad_credentials(api, session):
    session.async_authenticate.return_value = False
    with pytest.raises(BadCredentialsError):
        api.sign_in("alice", "pw")


def test_captcha_and_retry_headers(api, session):
    session.async_authenticate.side_effect = _captcha()
    step = api.sign_in("alice", "pw")
    assert step.as_dict() == {
        "status": "captcha_required", "captcha_token": "tok/1",
        "captcha_url": "https://verify.proton.me/?methods=captcha&token=tok%2F1"}

    session.async_authenticate.side_effect = None
    assert api.sign_in("alice", "pw", step.captcha_token).status == "logged_in"
    assert session.async_authenticate.await_args.kwargs["additional_headers"] == {
        "x-pm-human-verification-token-type": "captcha",
        "x-pm-human-verification-token": "tok/1"}


@pytest.mark.parametrize("error", [_captcha(key="Methods"), _captcha(methods=())])
def test_captcha_recognised_in_other_shapes(api, session, error):
    session.async_authenticate.side_effect = error
    assert api.sign_in("alice", "pw").status == "captcha_required"


@pytest.mark.parametrize("error", [_captcha(methods=("sms",)), _captcha(token=None),
                                   _captcha(methods=("email",), key="Methods")])
def test_unsupported_verification(api, session, error):
    session.async_authenticate.side_effect = error
    with pytest.raises(ProtonUnavailableError):
        api.sign_in("alice", "pw")


def test_proton_refusal_keeps_its_reason(api, session):
    session.async_authenticate.side_effect = ProtonAPIError(
        429, {}, {"Code": 2028, "Error": "Too many recent logins"})
    with pytest.raises(ProtonUnavailableError, match="Too many recent logins"):
        api.sign_in("alice", "pw")


@pytest.mark.parametrize("error", [ProtonAPINotReachable("pw-secret"), RuntimeError("pw-secret")])
def test_unexpected_errors_hide_their_text(api, session, error, caplog):
    session.async_authenticate.side_effect = error
    with caplog.at_level(logging.DEBUG), pytest.raises(ProtonUnavailableError) as e:
        api.sign_in("alice", "pw-secret")
    assert "secret" not in str(e.value) and "secret" not in caplog.text


@pytest.mark.parametrize("loaded", [True, False])
def test_already_logged_in_only_loads_missing_data(api, session, loaded):
    api._api.is_user_logged_in.return_value = True
    session.loaded = loaded
    assert api.sign_in("alice", "pw").status == "logged_in"
    session.async_authenticate.assert_not_awaited()
    assert session.fetch_session_data.await_count == (0 if loaded else 1)


def test_alternative_routing_choice_is_applied_again(api):
    api.set_alternative_routing(False)
    with patch.object(api, "set_alternative_routing") as again:
        api.sign_in("alice", "pw")
    again.assert_called_once_with(False)


def test_2fa_ok(api, session):
    session.needs_twofa = True
    assert api.sign_in_2fa("123456").status == "logged_in"
    session.async_validate_2fa_code.assert_awaited_once_with("123456")
    session.fetch_session_data.assert_awaited_once()


def test_2fa_wrong_code_can_retry(api, session):
    session.needs_twofa = True
    session.async_validate_2fa_code.return_value = False
    with pytest.raises(TwoFactorError) as e:
        api.sign_in_2fa("1")
    assert e.value.restart is False


def test_2fa_session_dropped(api, session):
    session.needs_twofa = True
    session.async_validate_2fa_code.side_effect = ProtonAPIAuthenticationNeeded(
        422, {}, {"Code": 8002, "Error": "Incorrect code"})
    with pytest.raises(TwoFactorError) as e:
        api.sign_in_2fa("1")
    assert e.value.restart is True


def test_2fa_without_open_login(api, session):
    session.authenticated = False
    with pytest.raises(TwoFactorError) as e:
        api.sign_in_2fa("1")
    assert e.value.restart is True
    session.async_validate_2fa_code.assert_not_awaited()
