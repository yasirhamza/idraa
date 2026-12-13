"""``services.users.get_user`` is org-scoped by construction (#296).

The bare primary-key lookup (``org_id`` omitted) was a latent IDOR on the admin user routes;
every caller passes an organisation id, so the parameter is required and the unscoped branch is
gone. A cross-org id yields ``None``, exactly like a missing id.
"""

from __future__ import annotations

import inspect
import uuid

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from idraa.services.users import get_user
from tests.factories import create_org, create_user


def test_org_id_is_a_required_parameter() -> None:
    param = inspect.signature(get_user).parameters["org_id"]
    assert param.default is inspect.Parameter.empty
    assert param.kind is inspect.Parameter.POSITIONAL_OR_KEYWORD


def test_omitting_org_id_is_a_type_error_at_call_time() -> None:
    with pytest.raises(TypeError, match="org_id"):
        get_user(None, uuid.uuid4())  # type: ignore[call-arg, arg-type, unused-coroutine]


async def test_returns_the_user_in_its_own_org_and_none_across_orgs(
    db_session: AsyncSession,
) -> None:
    org_a = await create_org(db_session, name="Org A")
    org_b = await create_org(db_session, name="Org B")
    user = await create_user(db_session, org_a, email="a@test.local")
    await db_session.commit()

    found = await get_user(db_session, user.id, org_a.id)
    assert found is not None
    assert found.id == user.id
    assert await get_user(db_session, user.id, org_b.id) is None
    assert await get_user(db_session, uuid.uuid4(), org_a.id) is None
