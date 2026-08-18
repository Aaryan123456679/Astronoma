import re

import jwt
from argon2 import PasswordHasher

from core.clock import Clock
from core.errors import Conflict, NotFound, PermissionDenied, Unauthenticated
from core.hashing import constant_time_eq, hmac_sha256_hex, random_secret, verify_password
from core.ids import ulid_new
from core.threadpool import BoundedCpuPool
from iam.crypto import ApiKeySecretCrypto
from iam.models import ApiKey, Binding, Organization, Principal, ResolvedPermissions, Role
from iam.permissions import PERMISSION_CATALOG, PERMISSION_NAMES, SYSTEM_ROLE_VIEWER
from iam.ports import (
    BindingRepo,
    IamCachePort,
    KeyRepo,
    OrgRepo,
    PrincipalRepo,
    RoleRepo,
    TokenStore,
)

_JWT_ALG = "HS256"
_ORG_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")


class AuthService:
    def __init__(
        self,
        *,
        principals: PrincipalRepo,
        keys: KeyRepo,
        bindings: BindingRepo,
        orgs: OrgRepo,
        tokens: TokenStore,
        cache: IamCachePort,
        hasher: PasswordHasher,
        cpu_pool: BoundedCpuPool,
        key_crypto: ApiKeySecretCrypto,
        jwt_secret: str,
        jwt_access_ttl_s: int,
        clock: Clock,
    ) -> None:
        self._principals = principals
        self._keys = keys
        self._bindings = bindings
        self._orgs = orgs
        self._tokens = tokens
        self._cache = cache
        self._hasher = hasher
        self._cpu = cpu_pool
        self._key_crypto = key_crypto
        self._jwt_secret = jwt_secret
        self._jwt_access_ttl_s = jwt_access_ttl_s
        self._clock = clock
        # Precomputed once at construction (a one-time, boot-time cost) so
        # the unknown-email timing-safety path in login() never runs argon2
        # synchronously on the event loop per request.
        self._dummy_hash = hasher.hash("dummy-password-for-timing-safety")

    # ── principal creation (no public signup — admin/owner only) ───

    async def create_principal_in_org(
        self,
        *,
        org_id: str,
        email: str,
        password: str,
        display_name: str,
        key_name: str = "default",
    ) -> tuple[Principal, ApiKey, str]:
        org = await self._orgs.get(org_id)
        if org is None:
            raise NotFound(f"org {org_id!r} not found")
        if org.disabled:
            raise Conflict(f"org {org_id!r} is disabled")

        return await self._create_principal(
            org_id=org_id, is_owner=False, email=email, password=password,
            display_name=display_name, key_name=key_name,
        )

    async def create_owner_principal(
        self, *, email: str, password: str, display_name: str, key_name: str = "default"
    ) -> tuple[Principal, ApiKey, str]:
        """Bootstrap-only (see app/bootstrap_owner.py) — not reachable over HTTP."""
        return await self._create_principal(
            org_id=None, is_owner=True, email=email, password=password,
            display_name=display_name, key_name=key_name,
        )

    async def _create_principal(
        self,
        *,
        org_id: str | None,
        is_owner: bool,
        email: str,
        password: str,
        display_name: str,
        key_name: str,
    ) -> tuple[Principal, ApiKey, str]:
        existing = await self._principals.get_by_email(email)
        if existing is not None:
            raise Conflict(f"an account with email {email!r} already exists")

        password_hash = await self._cpu.run(self._hasher.hash, password)
        principal = Principal(
            id=ulid_new(),
            kind="user",
            email=email,
            display_name=display_name,
            password_hash=password_hash,
            disabled=False,
            org_id=org_id,
            is_owner=is_owner,
            created_at=self._clock.now_utc(),
            updated_at=self._clock.now_utc(),
        )
        await self._principals.create(principal)

        if not is_owner:
            # Owners bypass the permission catalog entirely (ResolvedPermissions
            # .allows() short-circuits on is_owner) — no binding needed.
            await self._bindings.create(
                Binding(
                    id=ulid_new(),
                    principal_id=principal.id,
                    role_id=SYSTEM_ROLE_VIEWER,
                    scope_type="global",
                    scope_bucket=None,
                    created_at=self._clock.now_utc(),
                )
            )

        api_key, secret = await self._create_key_internal(principal.id, key_name)
        return principal, api_key, secret

    # ── login ──────────────────────────────────────────────────────

    async def login(self, *, email: str, password: str) -> tuple[str, str]:
        principal = await self._principals.get_by_email(email)
        if principal is None or principal.password_hash is None:
            # Run a dummy verify so unknown-email timing matches known-email
            # timing, using the precomputed hash so this stays off the event
            # loop (see _dummy_hash comment in __init__).
            await self._cpu.run(verify_password, self._hasher, self._dummy_hash, password)
            raise Unauthenticated("invalid email or password")

        ok = await self._cpu.run(
            verify_password, self._hasher, principal.password_hash, password
        )
        if not ok:
            raise Unauthenticated("invalid email or password")
        if principal.disabled:
            raise Unauthenticated("account disabled")
        if principal.org_id is not None:
            org = await self._orgs.get(principal.org_id)
            if org is None or org.disabled:
                raise Unauthenticated("account's organization is disabled")

        access = self._issue_access_jwt(principal.id)
        refresh, _ = await self._tokens.issue(principal.id, chain_id=None)
        return access, refresh

    async def refresh(self, presented_refresh_token: str) -> tuple[str, str]:
        result = await self._tokens.rotate(presented_refresh_token)
        if not result.ok:
            raise Unauthenticated("refresh token invalid, expired, or reused")

        access = self._issue_access_jwt(result.principal_id)  # type: ignore[arg-type]
        new_refresh, _ = await self._tokens.issue(
            result.principal_id,  # type: ignore[arg-type]
            chain_id=result.chain_id,
            rotated_from=result.old_token_id,
        )
        return access, new_refresh

    async def logout(self, presented_refresh_token: str) -> None:
        result = await self._tokens.rotate(presented_refresh_token)
        chain_id = result.chain_id
        if chain_id:
            await self._tokens.revoke_chain(chain_id)

    # ── access token verification (used by auth middleware) ───────

    def _issue_access_jwt(self, principal_id: str) -> str:
        now = self._clock.now_utc()
        claims = {
            "sub": principal_id,
            "iat": int(now.timestamp()),
            "exp": int(now.timestamp()) + self._jwt_access_ttl_s,
            "kind": "access",
            "jti": ulid_new(),
        }
        return jwt.encode(claims, self._jwt_secret, algorithm=_JWT_ALG)

    def verify_access_jwt(self, token: str) -> str:
        try:
            claims = jwt.decode(token, self._jwt_secret, algorithms=[_JWT_ALG])
        except jwt.PyJWTError as e:
            raise Unauthenticated(f"invalid access token: {e}") from e
        return str(claims["sub"])

    # ── HMAC (API key) verification (used by auth middleware) ─────

    async def verify_hmac(self, key_id: str, presented_signature: str, string_to_sign: str) -> str:
        key = await self._keys.get(key_id)
        if key is None or key.status != "ACTIVE":
            raise Unauthenticated("unknown or revoked API key")

        secret = self._key_crypto.decrypt(key_id, key.secret_enc)
        expected = hmac_sha256_hex(secret.encode("utf-8"), string_to_sign)
        if not constant_time_eq(expected, presented_signature):
            raise Unauthenticated("HMAC signature mismatch")

        return key.principal_id

    # ── permission resolution (cache-through) ──────────────────────

    async def get_permissions(self, pid: str) -> ResolvedPermissions:
        cached = await self._cache.get(pid)
        if cached is not None:
            return cached
        resolved = await self._bindings.resolve_permissions(pid)
        await self._cache.set(pid, resolved)
        return resolved

    # ── API keys (write-through) ────────────────────────────────

    async def _create_key_internal(self, principal_id: str, name: str) -> tuple[ApiKey, str]:
        key_id = "AKA_" + ulid_new()
        secret = random_secret(32)
        secret_enc = self._key_crypto.encrypt(key_id, secret)
        key = ApiKey(
            id=key_id,
            principal_id=principal_id,
            name=name,
            secret_enc=secret_enc,
            status="ACTIVE",
            created_at=self._clock.now_utc(),
            revoked_at=None,
            last_used_at=None,
        )
        await self._keys.create(key)
        return key, secret

    async def create_key(self, principal_id: str, name: str) -> tuple[ApiKey, str]:
        return await self._create_key_internal(principal_id, name)

    async def list_keys(self, principal_id: str) -> list[ApiKey]:
        return await self._keys.list_for(principal_id)

    async def revoke_key(self, key_id: str) -> None:
        key = await self._keys.get(key_id)
        if key is None:
            raise NotFound(f"api key {key_id!r} not found")
        await self._keys.revoke(key_id)
        await self._cache.invalidate(key.principal_id)  # write-through, HLD §4.3

    async def touch_key_last_used(self, key_id: str) -> None:
        await self._keys.touch_last_used(key_id)


class IamService:
    """Orgs, roles, bindings, and principal management. Every mutation that
    changes what a principal can do invalidates iamcache synchronously
    (write-through, the HLD's one caching exemption).

    Callers pass `caller_org_id`/`caller_is_owner` for any method that
    operates on a resource by opaque id (role_id, binding_id, principal_id)
    rather than through an org-scoped URL path — the URL-level org gate in
    app/deps.py only checks that the *path's* org matches the caller, it
    can't know whether e.g. a role_id embedded in the request body actually
    belongs to that org. These checks are the defense-in-depth layer that
    catches a caller from org A referencing org B's resource ids directly.
    """

    def __init__(
        self,
        *,
        principals: PrincipalRepo,
        roles: RoleRepo,
        bindings: BindingRepo,
        orgs: OrgRepo,
        cache: IamCachePort,
        clock: Clock,
    ) -> None:
        self._principals = principals
        self._roles = roles
        self._bindings = bindings
        self._orgs = orgs
        self._cache = cache
        self._clock = clock

    def permission_catalog(self) -> dict[str, str]:
        return dict(PERMISSION_CATALOG)

    def _check_org_access(
        self, resource_org_id: str | None, caller_org_id: str, caller_is_owner: bool
    ) -> None:
        if caller_is_owner:
            return
        if resource_org_id != caller_org_id:
            raise PermissionDenied("resource does not belong to your organization")

    # ── organizations (owner-only; enforced by require_owner at the
    #    router layer, not re-checked here) ────────────────────────

    async def create_org(self, *, slug: str, display_name: str) -> Organization:
        if not _ORG_SLUG_RE.match(slug):
            raise Conflict(f"invalid org slug {slug!r}")
        if await self._orgs.get(slug) is not None:
            raise Conflict(f"org {slug!r} already exists")
        org = Organization(
            slug=slug, display_name=display_name, disabled=False,
            created_at=self._clock.now_utc(), updated_at=self._clock.now_utc(),
        )
        await self._orgs.create(org)
        return org

    async def get_org(self, slug: str) -> Organization:
        org = await self._orgs.get(slug)
        if org is None:
            raise NotFound(f"org {slug!r} not found")
        return org

    async def list_orgs(self) -> list[Organization]:
        return await self._orgs.list_all()

    async def set_org_disabled(self, slug: str, disabled: bool) -> None:
        await self.get_org(slug)
        await self._orgs.set_disabled(slug, disabled)
        # Disabling an org doesn't retroactively invalidate already-cached
        # permissions for its principals, but login() re-checks org.disabled
        # every time, and iamcache's 300s TTL bounds the staleness window
        # for principals with an already-active session — consistent with
        # the write-behind-style bounded staleness used elsewhere.

    # ── principals ──────────────────────────────────────────────

    async def get_principal(
        self, pid: str, *, caller_org_id: str, caller_is_owner: bool
    ) -> Principal:
        p = await self._principals.get(pid)
        if p is None:
            raise NotFound(f"principal {pid!r} not found")
        self._check_org_access(p.org_id, caller_org_id, caller_is_owner)
        return p

    async def list_principals(self, org_id: str) -> list[Principal]:
        return await self._principals.list_by_org(org_id)

    async def set_principal_disabled(
        self, pid: str, disabled: bool, *, caller_org_id: str, caller_is_owner: bool
    ) -> None:
        await self.get_principal(pid, caller_org_id=caller_org_id, caller_is_owner=caller_is_owner)
        await self._principals.set_disabled(pid, disabled)
        await self._cache.invalidate(pid)

    # ── roles ───────────────────────────────────────────────────

    async def create_role(
        self, *, org_id: str, name: str, description: str, permissions: set[str], created_by: str
    ) -> Role:
        unknown = permissions - PERMISSION_NAMES
        if unknown:
            raise Conflict(f"unknown permissions: {sorted(unknown)}")
        if await self._roles.get_by_name(name, None) is not None:
            raise Conflict(f"{name!r} is a reserved system role name")
        if await self._roles.get_by_name(name, org_id) is not None:
            raise Conflict(f"role {name!r} already exists in this org")

        role = Role(
            id=ulid_new(),
            name=name,
            description=description,
            is_system=False,
            org_id=org_id,
            created_by=created_by,
            created_at=self._clock.now_utc(),
            updated_at=self._clock.now_utc(),
        )
        await self._roles.create(role, permissions)
        return role

    async def get_role(
        self, role_id: str, *, caller_org_id: str, caller_is_owner: bool
    ) -> tuple[Role, set[str]]:
        role = await self._roles.get(role_id)
        if role is None:
            raise NotFound(f"role {role_id!r} not found")
        if not role.is_system:
            self._check_org_access(role.org_id, caller_org_id, caller_is_owner)
        perms = await self._roles.get_permissions(role_id)
        return role, perms

    async def list_roles(self, org_id: str) -> list[Role]:
        return await self._roles.list_visible_to_org(org_id)

    async def update_role(
        self,
        role_id: str,
        *,
        caller_org_id: str,
        caller_is_owner: bool,
        name: str | None = None,
        description: str | None = None,
        permissions: set[str] | None = None,
    ) -> None:
        role, _ = await self.get_role(
            role_id, caller_org_id=caller_org_id, caller_is_owner=caller_is_owner
        )
        if role.is_system:
            raise PermissionDenied(f"system role {role.name!r} is immutable")

        if name is not None or description is not None:
            await self._roles.update_meta(role_id, name=name, description=description)
        if permissions is not None:
            unknown = permissions - PERMISSION_NAMES
            if unknown:
                raise Conflict(f"unknown permissions: {sorted(unknown)}")
            await self._roles.update_perms(role_id, permissions)
            bound = await self._roles.principals_bound_to(role_id)
            await self._cache.invalidate_many(bound)

    async def delete_role(
        self, role_id: str, *, caller_org_id: str, caller_is_owner: bool
    ) -> None:
        role, _ = await self.get_role(
            role_id, caller_org_id=caller_org_id, caller_is_owner=caller_is_owner
        )
        if role.is_system:
            raise PermissionDenied(f"system role {role.name!r} is immutable")
        if await self._roles.is_bound(role_id):
            raise Conflict("role has active bindings; delete bindings first")
        await self._roles.delete(role_id)

    # ── bindings ────────────────────────────────────────────────

    async def create_binding(
        self,
        *,
        principal_id: str,
        role_id: str,
        scope_type: str,
        scope_bucket: str | None,
        caller_org_id: str,
        caller_is_owner: bool,
    ) -> Binding:
        await self.get_principal(
            principal_id, caller_org_id=caller_org_id, caller_is_owner=caller_is_owner
        )
        await self.get_role(role_id, caller_org_id=caller_org_id, caller_is_owner=caller_is_owner)
        # scope_bucket existence-within-org is enforced by the storage layer
        # at read/write time (buckets are looked up (org, name)-scoped
        # already); a binding referencing a bucket that doesn't exist yet
        # (or in the wrong org) simply never matches anything, so no
        # separate check is needed here beyond the principal/role org checks
        # above — kept simple rather than adding a storage dependency to IAM.

        binding = Binding(
            id=ulid_new(),
            principal_id=principal_id,
            role_id=role_id,
            scope_type=scope_type,  # type: ignore[arg-type]
            scope_bucket=scope_bucket,
            created_at=self._clock.now_utc(),
        )
        await self._bindings.create(binding)
        await self._cache.invalidate(principal_id)
        return binding

    async def list_bindings(self, org_id: str) -> list[Binding]:
        return await self._bindings.list_by_org(org_id)

    async def delete_binding(
        self, binding_id: str, *, caller_org_id: str, caller_is_owner: bool
    ) -> None:
        binding = await self._bindings.get(binding_id)
        if binding is None:
            raise NotFound(f"binding {binding_id!r} not found")
        # Authorize via the bound principal's org (bindings have no org_id
        # of their own by design — see plan).
        await self.get_principal(
            binding.principal_id, caller_org_id=caller_org_id, caller_is_owner=caller_is_owner
        )
        await self._bindings.delete(binding_id)
        await self._cache.invalidate(binding.principal_id)
