"""Phase 4: identity (bcrypt + JWT), BOLA/RBAC checks and rate limiting."""

import os
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
from threading import Lock

import bcrypt
import jwt
from fastapi import HTTPException, Request

JWT_SECRET = os.environ.get("JWT_SECRET", "change-me-phase4-dev-secret-key-32b")
JWT_ALGORITHM = "HS256"
TOKEN_MINUTES = 60

ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "admin"

# username -> {"password_hash": bytes, "role": str}
USERS = {}
users_lock = Lock()


def hash_password(password):
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt())


def verify_password(password, password_hash):
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash)
    except ValueError:
        return False


def seed_admin():
    with users_lock:
        USERS[ADMIN_USERNAME] = {
            "password_hash": hash_password(ADMIN_PASSWORD),
            "role": "admin",
        }


def register_user(username, password):
    """Return True if created, False if the username is already taken."""
    with users_lock:
        if username in USERS:
            return False
        USERS[username] = {"password_hash": hash_password(password), "role": "student"}
        return True


def authenticate(username, password):
    """Return the user's role on success, None on bad credentials."""
    user = USERS.get(username)
    if not user or not verify_password(password, user["password_hash"]):
        return None
    return user["role"]


def create_token(username, role):
    now = datetime.now(timezone.utc)
    payload = {
        "sub": username,
        "role": role,
        "iat": now,
        "exp": now + timedelta(minutes=TOKEN_MINUTES),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def decode_request_token(request):
    """Return the JWT claims from the Authorization header, or None."""
    header = request.headers.get("Authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    try:
        claims = jwt.decode(token.strip(), JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.PyJWTError:
        return None
    if not claims.get("sub"):
        return None
    return claims


def unauthorized():
    return HTTPException(
        status_code=401,
        detail="Unauthorized",
        headers={"WWW-Authenticate": "Bearer"},
    )


def require_owner(request: Request, student_id: str):
    """BOLA lock: the token's sub must equal the student_id in the URL."""
    claims = decode_request_token(request)
    if not claims or claims["sub"] != student_id:
        raise unauthorized()
    return claims


def require_owner_or_admin(request: Request, student_id: str):
    """RBAC: owner of the record, or any token with role=admin."""
    claims = decode_request_token(request)
    if not claims:
        raise unauthorized()
    if claims["sub"] == student_id or claims.get("role") == "admin":
        return claims
    raise unauthorized()


class SlidingWindowLimiter:
    """Sliding-window log: at most `limit` requests per `window` seconds per key."""

    def __init__(self, limit=10, window=60.0):
        self.limit = limit
        self.window = window
        self.hits = defaultdict(deque)
        self.lock = Lock()

    def allow(self, key, now=None):
        now = time.monotonic() if now is None else now
        with self.lock:
            log = self.hits[key]
            while log and now - log[0] >= self.window:
                log.popleft()
            if len(log) >= self.limit:
                return False
            log.append(now)
            return True

    def reset(self):
        with self.lock:
            self.hits.clear()


audit_limiter = SlidingWindowLimiter(limit=10, window=60.0)


def client_key(request):
    """Rate-limit key: JWT subject when a valid token is sent, else client IP."""
    claims = decode_request_token(request)
    if claims:
        return "user:" + claims["sub"]
    forwarded = request.headers.get("X-Forwarded-For", "")
    ip = forwarded.split(",")[0].strip() if forwarded else ""
    if not ip and request.client:
        ip = request.client.host
    return "ip:" + (ip or "unknown")
