import jwt
from argon2 import PasswordHasher

from core.clock import Clock
from core.errors import Conflict, NotFound, PermissionDenied, Unauthenticated
from core.hashing import constant_time_eq, hmac_sha256_hex, random_secret, verify_password
from core.ids import ulid_new
from core.threadpool import BoundedCpuPool
from iam.crypto import ApiKeySecretCrypto
from iam.models import ApiKey, Binding, Principal, ResolvedPermissions, Role
from iam.permissions import PERMISSION_CATALOG, PERMISSION_NAMES, SYSTEM_ROLE_VIEWER
from iam.ports import BindingRepo, IamCachePort, KeyRepo, PrincipalRepo, RoleRepo, TokenStore

_JWT_ALG = "HS256"


class AuthService:
    def __init__(
        self,
        *,
        principals: PrincipalRepo,
        keys: KeyRepo,
        bindings: BindingRepo,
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

    # ── signup / login ──────────────────────────────────────────

    async def signup(
        self, *, email: str, password: str, display_name: str, key_name: str = "default"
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
            created_at=self._clock.now_utc(),
            updated_at=self._clock.now_utc(),
        )
        await self._principals.create(principal)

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
        return claims["sub"]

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
    """Roles, bindings, and principal management. Every mutation that changes
    what a principal can do invalidates iamcache synchronously (write-through,
    the HLD's one caching exemption)."""

    def __init__(
        self,
        *,
        principals: PrincipalRepo,
        roles: RoleRepo,
        bindings: BindingRepo,
        cache: IamCachePort,
        clock: Clock,
    ) -> None:
        self._principals = principals
        self._roles = roles
        self._bindings = bindings
        self._cache = cache
        self._clock = clock

    def permission_catalog(self) -> dict[str, str]:
        return dict(PERMISSION_CATALOG)

    # ── principals ──────────────────────────────────────────────

    async def get_principal(self, pid: str) -> Principal:
        p = await self._principals.get(pid)
        if p is None:
            raise NotFound(f"principal {pid!r} not found")
        return p

    async def list_principals(self) -> list[Principal]:
        return await self._principals.list_all()

    async def set_principal_disabled(self, pid: str, disabled: bool) -> None:
        await self.get_principal(pid)
        await self._principals.set_disabled(pid, disabled)
        await self._cache.invalidate(pid)

    # ── roles ───────────────────────────────────────────────────

    async def create_role(
        self, *, name: str, description: str, permissions: set[str], created_by: str
    ) -> Role:
        unknown = permissions - PERMISSION_NAMES
        if unknown:
            raise Conflict(f"unknown permissions: {sorted(unknown)}")
        existing = await self._roles.get_by_name(name)
        if existing is not None:
            raise Conflict(f"role {name!r} already exists")

        role = Role(
            id=ulid_new(),
            name=name,
            description=description,
            is_system=False,
            created_by=created_by,
            created_at=self._clock.now_utc(),
            updated_at=self._clock.now_utc(),
        )
        await self._roles.create(role, permissions)
        return role

    async def get_role(self, role_id: str) -> tuple[Role, set[str]]:
        role = await self._roles.get(role_id)
        if role is None:
            raise NotFound(f"role {role_id!r} not found")
        perms = await self._roles.get_permissions(role_id)
        return role, perms

    async def list_roles(self) -> list[Role]:
        return await self._roles.list_all()

    async def update_role(
        self,
        role_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
        permissions: set[str] | None = None,
    ) -> None:
        role, _ = await self.get_role(role_id)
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

    async def delete_role(self, role_id: str) -> None:
        role, _ = await self.get_role(role_id)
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
    ) -> Binding:
        await self.get_principal(principal_id)
        await self.get_role(role_id)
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

    async def list_bindings(self) -> list[Binding]:
        return await self._bindings.list_all()

    async def delete_binding(self, binding_id: str) -> None:
        binding = await self._bindings.get(binding_id)
        if binding is None:
            raise NotFound(f"binding {binding_id!r} not found")
        await self._bindings.delete(binding_id)
        await self._cache.invalidate(binding.principal_id)
