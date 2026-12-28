# Copyright (c) 2023-present Plane Software, Inc. and contributors
# SPDX-License-Identifier: AGPL-3.0-only
# See the LICENSE file for details.

# Django imports
from django.views import View
from django.contrib.auth import logout
from django.conf import settings
from django.http import HttpResponseRedirect
from django.utils import timezone

# Module imports
from plane.authentication.utils.host import base_host, user_ip
from plane.db.models import User
from plane.utils.path_validator import get_safe_redirect_url


class SignOutAuthSpaceEndpoint(View):
    def get(self, request):
        # When the proxy session has expired, the proxy answers the POST with its sign-in
        # and then returns here with a GET. A GET never signs anyone out.
        if settings.MPASS_SIGNOUT_URL:
            return HttpResponseRedirect(settings.MPASS_SIGNOUT_URL)
        return self.http_method_not_allowed(request)

    def post(self, request):
        next_path = request.POST.get("next_path")

        try:
            user = User.objects.get(pk=request.user.id)
            user.last_logout_ip = user_ip(request=request)
            user.last_logout_time = timezone.now()
            user.save()
        except Exception:
            pass
        finally:
            # Always clear the Django session, even if user lookup/save failed
            logout(request)

        # Behind the sign-in proxy, Plane's own pages sign the person in again,
        # so leave for the configured address.
        if settings.MPASS_SIGNOUT_URL:
            return HttpResponseRedirect(settings.MPASS_SIGNOUT_URL)

        url = get_safe_redirect_url(base_url=base_host(request=request, is_space=True), next_path=next_path)
        return HttpResponseRedirect(url)
