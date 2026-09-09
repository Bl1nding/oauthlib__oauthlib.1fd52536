"""
oauthlib.openid.connect.core.grant_types
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
"""
import logging

from oauthlib.oauth2.rfc6749.errors import InvalidRequestError
from oauthlib.oauth2.rfc6749.grant_types.implicit import (
    ImplicitGrant as OAuth2ImplicitGrant,
)

from .base import GrantTypeBase

log = logging.getLogger(__name__)


class ImplicitGrant(GrantTypeBase):

    def __init__(self, request_validator=None, **kwargs):
        self.proxy_target = OAuth2ImplicitGrant(
            request_validator=request_validator, **kwargs)
        self.register_response_type('id_token')
        self.register_response_type('id_token token')
        self.custom_validators.post_auth.append(
            self.openid_authorization_validator)
        self.register_token_modifier(self.add_id_token)

    def add_id_token(self, token, token_handler, request):
        if 'state' not in token and request.state:
            token['state'] = request.state
        return super().add_id_token(token, token_handler, request, nonce=request.nonce)

    def openid_authorization_validator(self, request):
        """Additional validation when following the implicit flow.
        """
        request_info = super().openid_authorization_validator(request)
        if not request_info:  # returns immediately if OAuth2.0
            return request_info
        return request_info
