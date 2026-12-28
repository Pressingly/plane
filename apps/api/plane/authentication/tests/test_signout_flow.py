# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.
"""
Sign-out through the real middleware stack: the session ends, and the browser goes to
MPASS_SIGNOUT_URL when it is set.

Run (from apps/api/):
    pytest plane/authentication/tests/test_signout_flow.py -v
"""

import os
import subprocess
import sys
from importlib import import_module
from unittest.mock import patch

import pytest
from django.conf import settings as django_settings
from django.contrib.sessions.backends.base import SessionBase
from django.test import Client

from plane.authentication.middleware.mpass_token import MpassTokenVerifier
from plane.authentication.tests.test_proxy_auth_trust import (  # noqa: F401
    EDGE_SECRET,
    _mpass_settings,
    id_token_claims,
    proxied,
    sign,
    trusting_verifier,
)
from plane.db.models import User

SIGNOUT_URL = "https://portal.example.com"
WEB_URL = "https://plane.example.com"
APP = "/auth/sign-out/"
SPACE = "/auth/spaces/sign-out/"
BOTH = pytest.mark.parametrize("path", [APP, SPACE])

pytestmark = [pytest.mark.unit, pytest.mark.django_db]


@pytest.fixture(autouse=True)
def _urls(settings, _mpass_settings):  # noqa: F811
    settings.MPASS_SIGNOUT_URL = SIGNOUT_URL
    settings.WEB_URL = WEB_URL
    settings.APP_BASE_URL = None
    settings.SPACE_BASE_URL = None
    settings.SESSION_COOKIE_SECURE = False
    settings.CSRF_COOKIE_SECURE = False


@pytest.fixture
def browser():
    with patch.object(MpassTokenVerifier, "from_settings", return_value=trusting_verifier()):
        client = Client(enforce_csrf_checks=True)
        client.get("/auth/get-csrf-token/")
        yield client


def headers_for(name):
    email = f"{name}@example.com"
    token = sign(id_token_claims(**{"email": email, "cognito:username": f"mpass-{name}"}))
    return {**proxied(email, token, f"mpass-{name}"), "HTTP_X_MPASS_EDGE_SECRET": EDGE_SECRET}


def session_key(client):
    cookie = client.cookies.get(django_settings.SESSION_COOKIE_NAME)
    return cookie.value if cookie else ""


def session_exists(key) -> bool:
    store: SessionBase = import_module(django_settings.SESSION_ENGINE).SessionStore()
    return store.exists(key)


def signed_in(client, name="alice"):
    client.get("/api/users/me/", **headers_for(name))
    key = session_key(client)
    assert key and session_exists(key)
    return key


def sign_out(client, path=APP, name="alice", **data):
    csrf = client.get("/auth/get-csrf-token/").json()["csrf_token"]
    return client.post(path, {"csrfmiddlewaretoken": csrf, **data}, **headers_for(name))


@BOTH
def test_ends_the_session_and_goes_to_the_configured_address(browser, path):
    key = signed_in(browser)

    response = sign_out(browser, path)

    assert (response.status_code, response["Location"]) == (302, SIGNOUT_URL)
    assert not session_exists(key)
    assert session_key(browser) == ""


@pytest.mark.parametrize("path, target", [(APP, WEB_URL), (SPACE, f"{WEB_URL}/spaces")])
def test_without_the_setting_goes_back_to_plane(browser, settings, path, target):
    settings.MPASS_SIGNOUT_URL = ""
    key = signed_in(browser)

    response = sign_out(browser, path)

    assert (response.status_code, response["Location"]) == (302, target)
    assert not session_exists(key)


@BOTH
def test_without_a_csrf_token_nobody_is_signed_out(browser, path):
    key = signed_in(browser)

    response = browser.post(path, **headers_for("alice"))

    assert response.get("Location") != SIGNOUT_URL
    assert session_exists(key)


@BOTH
def test_the_request_cannot_choose_the_address(browser, path):
    evil = "https://evil.example.net"
    signed_in(browser)

    response = sign_out(browser, f"{path}?next={evil}&rd={evil}&next_path={evil}", next_path=evil, rd=evil)

    assert response["Location"] == SIGNOUT_URL


@BOTH
def test_an_expired_session_leaves_no_new_one_behind(browser, path):
    signed_in(browser)
    del browser.cookies[django_settings.SESSION_COOKIE_NAME]

    response = sign_out(browser, path)

    assert response["Location"] == SIGNOUT_URL
    assert session_key(browser) == ""


def test_the_next_person_gets_their_own_session(browser):
    signed_in(browser, "alice")
    sign_out(browser)

    signed_in(browser, "bob")

    session = import_module(django_settings.SESSION_ENGINE).SessionStore(session_key(browser))
    assert str(session["_auth_user_id"]) == str(User.objects.get(email="bob@example.com").id)


@BOTH
def test_get_leaves_without_signing_out(browser, path):
    key = signed_in(browser)

    response = browser.get(path, **headers_for("alice"))

    assert (response.status_code, response["Location"]) == (302, SIGNOUT_URL)
    assert session_exists(key)


@BOTH
def test_get_is_refused_without_the_setting(browser, settings, path):
    settings.MPASS_SIGNOUT_URL = ""

    assert browser.get(path).status_code == 405


@pytest.mark.parametrize("env, expected", [({"MPASS_SIGNOUT_URL": f" {SIGNOUT_URL} "}, SIGNOUT_URL), ({}, "")])
def test_the_setting_is_read_from_the_environment(env, expected):
    base = {k: v for k, v in os.environ.items() if k != "MPASS_SIGNOUT_URL"}
    code = "from django.conf import settings; print('value=' + settings.MPASS_SIGNOUT_URL)"

    result = subprocess.run(
        [sys.executable, "-c", code], env={**base, **env}, capture_output=True, text=True, check=True
    )

    assert f"value={expected}\n" in result.stdout
