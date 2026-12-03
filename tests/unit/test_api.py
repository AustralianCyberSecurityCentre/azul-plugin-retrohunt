"""Unit tests for the current Retrohunt API route handlers.

Test route behaviour directly so authentication dependencies and the external
Retroindexer are not needed to exercise request handling.
"""

from types import SimpleNamespace
from unittest.mock import patch

from fastapi import Response

from azul_plugin_retrohunt.api import submit_hunt_route
from azul_plugin_retrohunt.models import RetrohuntSubmission


def test_submit_hunt_uses_authenticated_username():
    """The supplied submitter cannot override the authenticated caller."""
    submission = RetrohuntSubmission(
        search_type="Yara",
        search='rule r { strings: $a = "test" condition: $a }',
        submitter="untrusted-user",
    )
    ctx = SimpleNamespace(user_info=SimpleNamespace(username="tester"))
    response = Response()

    with (
        patch("azul_plugin_retrohunt.api.service.submit_hunt", return_value="hunt_test") as submit,
        patch(
            "azul_plugin_retrohunt.api.qr.fr", return_value={"data": {"retrohunt_id": "hunt_test"}}
        ) as format_response,
    ):
        result = submit_hunt_route(response, submission, ctx=ctx)

    saved_submission = submit.call_args.args[0]
    assert saved_submission.submitter == "tester"
    assert saved_submission.search == submission.search
    assert saved_submission.search_type == submission.search_type
    assert submission.submitter == "untrusted-user"
    format_response.assert_called_once_with(ctx, {"retrohunt_id": "hunt_test"}, response)
    assert result == {"data": {"retrohunt_id": "hunt_test"}}
