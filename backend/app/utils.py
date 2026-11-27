"""Shared helpers for routers (slug + personal-org creation)."""

from __future__ import annotations

import re


def slugify(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug or "org"


def unique_slug(db, base: str) -> str:
    from app.models.auth import Organization

    slug = base
    n = 1
    while db.query(Organization).filter(Organization.slug == slug).first():
        n += 1
        slug = f"{base}-{n}"
    return slug


def new_org_for_user(db, user, name: str):
    """Create a personal organisation and make the user its admin."""
    from app.models.auth import Organization, OrganizationMember

    slug = unique_slug(db, slugify(name))
    org = Organization(name=name, slug=slug)
    db.add(org)
    db.flush()
    db.add(OrganizationMember(organization_id=org.id, user_id=user.id, role="admin"))
    db.flush()
    return org
