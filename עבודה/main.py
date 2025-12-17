from flask import Flask, request, jsonify
import json, os, time, hashlib, secrets
from datetime import datetime

import bcrypt
from argon2 import PasswordHasher, Type
import pyotp

# =====================================================
# שרת אימות – לפי דרישות המטלה
# =====================================================
app = Flask(__name__)

with open("config.json", encoding="utf-8") as f:
    CONFIG = json.load(f)

with open("users.json", encoding="utf-8") as f:
    RAW_USERS = json.load(f)

# -----------------------------------------------------
# Pepper – רק אם מופעל בקונפיג
# -----------------------------------------------------
USE_PEPPER = CONFIG.get("use_pepper", False)
PEPPER = os.environ.get(CONFIG.get("pepper_env_var", "APP_PEPPER"), "") if USE_PEPPER else ""

# -----------------------------------------------------
# Argon2 config
#פרמטרים ברירת מחדל מהנספח HASH
# -----------------------------------------------------
ph = PasswordHasher(
    time_cost=1,
    memory_cost=65536,
    parallelism=1,
    type=Type.ID
)

USERS = {} #לשמירת המשתמשים לאחר עיבוד
ATTEMPTS = {} #מספר נסיונות כושלים

CAPTCHA_REQUIRED = set()   # משתמשים שחייבים CAPTCHA
### שינוי: Lockout קבוע (לא לפי זמן)
LOCKED_USERS = set()

# -----------------------------------------------------
# Rate limit
# -----------------------------------------------------
RATE_LIMIT_MODE = CONFIG.get("rate_limit_mode", "global")  # "global" / "per_user"
GLOBAL_ATTEMPTS = []
USER_ATTEMPTS_WINDOW = {}  # username -> timestamps

LOG_FILE = "log.attempts.jsonl"

# =====================================================
# Hashing
# =====================================================
def hash_password(password: str, salt: str | None, mode: str) -> str:
    mode = mode.lower()

    if USE_PEPPER:
        password = password + PEPPER

    if mode == "sha256":
        return hashlib.sha256((password + salt).encode()).hexdigest()

    elif mode == "bcrypt":
        return bcrypt.hashpw(password.encode(), bcrypt.gensalt(12)).decode()

    elif mode == "argon2":
        return ph.hash(password)

    else:
        raise ValueError("Unsupported hash mode")


def verify_password(password: str, salt: str | None, stored_hash: str, mode: str) -> bool:
    mode = mode.lower()

    if USE_PEPPER:
        password = password + PEPPER

    if mode == "sha256":
        return hashlib.sha256((password + salt).encode()).hexdigest() == stored_hash

    elif mode == "bcrypt":
        return bcrypt.checkpw(password.encode(), stored_hash.encode())

    elif mode == "argon2":
        try:
            ph.verify(stored_hash, password)
            return True
        except Exception:
            return False

    return False


# =====================================================
# יצירת משתמשים ראשונית
# =====================================================
for u in RAW_USERS:
    username = u["username"]
    raw_pw = u["password"]


    salt = secrets.token_hex(8) if CONFIG["hash_mode"] == "sha256" else None

    USERS[username] = {
    "salt": salt,
    "hash": hash_password(raw_pw, salt, CONFIG["hash_mode"]),
    "totp_secret": u.get("totp_secret")  # None אם לא קיים
}


# =====================================================
# Logging
# =====================================================
def log_attempt(username, result, flags, latency):
    entry = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "username": username,
        "hash_mode": CONFIG["hash_mode"],
        "protection_flags": flags,
        "result": result,
        "latency_ms": latency,
        "seed_group": CONFIG["seed_group"],
    }
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")


# =====================================================
# Rate limit helpers
# =====================================================
def clean_old_attempts(arr, now):
    while arr and arr[0] < now - 60:
        arr.pop(0)


def is_rate_limited(username, now):
    if not CONFIG.get("rate_limit", True):
        return False

    limit = CONFIG.get("max_attempts_per_minute", 100)

    if RATE_LIMIT_MODE == "global":
        clean_old_attempts(GLOBAL_ATTEMPTS, now)
        return len(GLOBAL_ATTEMPTS) >= limit

    else:
        USER_ATTEMPTS_WINDOW.setdefault(username, [])
        clean_old_attempts(USER_ATTEMPTS_WINDOW[username], now)
        return len(USER_ATTEMPTS_WINDOW[username]) >= limit


# =====================================================
# LOGIN
# =====================================================
@app.route("/login", methods=["POST"])
def login():
    start = time.time()
    data = request.get_json(force=True) or {}

    username = data.get("username")
    password = data.get("password")
    now = time.time()

    # רישום ל־rate limit
    if RATE_LIMIT_MODE == "global":
        GLOBAL_ATTEMPTS.append(now)
    else:
        USER_ATTEMPTS_WINDOW.setdefault(username, []).append(now)

    if is_rate_limited(username, now):
        latency = (time.time() - start) * 1000
        log_attempt(username, False, "rate_limited", latency)
        return jsonify({"error": "rate_limited"}), 429

    if username not in USERS:
        latency = (time.time() - start) * 1000
        log_attempt(username or "", False, "unknown_user", latency)
        return jsonify({"success": False}), 200

    # =========================
    # CAPTCHA – דרישה אחרי X כשלונות
    # =========================
    if CONFIG.get("captcha", False):
        if ATTEMPTS.get(username, 0) >= CONFIG.get("captcha_threshold", 5):
            captcha_token = data.get("captcha_token")
            if captcha_token != "VALID_CAPTCHA_TOKEN":
                latency = (time.time() - start) * 1000
                log_attempt(username, False, "captcha_required", latency)
                return jsonify({
                    "captcha_required": True
                }), 200

    if username in LOCKED_USERS:
        latency = (time.time() - start) * 1000
        log_attempt(username, False, "locked", latency)
        return jsonify({"locked": True}), 200

    user = USERS[username]
    
    success = verify_password(password, user["salt"], user["hash"], CONFIG["hash_mode"])

    if success:
    # אם למשתמש יש TOTP – דורשים שלב נוסף
        if CONFIG.get("enable_totp", False) and user.get("totp_secret"):
            latency = (time.time() - start) * 1000
            log_attempt(username, False, "totp_required", latency)
            return jsonify({"totp_required": True}), 200

        # אין TOTP → התחברות רגילה
        ATTEMPTS[username] = 0
        latency = (time.time() - start) * 1000
        log_attempt(username, True, "", latency)
        return jsonify({"success": True}), 200

    ATTEMPTS[username] = ATTEMPTS.get(username, 0) + 1

    flags = ""
    if CONFIG.get("lockout", True) and ATTEMPTS[username] >= CONFIG.get("user_lockout_threshold", 10):
        LOCKED_USERS.add(username)
        flags = "lockout"

    latency = (time.time() - start) * 1000
    log_attempt(username, False, flags, latency)
    return jsonify({"success": False}), 200

# =====================================================
# CAPTCHA – endpoint מנהל (לפי דרישות המטלה)
# =====================================================
@app.route("/admin/get_captcha_token", methods=["GET"])
def get_captcha_token():
    seed = request.args.get("group_seed")

    if str(seed) != str(CONFIG["seed_group"]):
        return jsonify({"error": "invalid_group_seed"}), 403

    return jsonify({
        "captcha_token": "VALID_CAPTCHA_TOKEN"
    }), 200


# =====================================================
# login_totp – endpoint מנהל (לפי דרישות המטלה)
# =====================================================
@app.route("/login_totp", methods=["POST"])
def login_totp():
    start = time.time()
    data = request.get_json(force=True) or {}

    username = data.get("username")
    totp_code = data.get("totp_code")

    if not username or not totp_code:
        latency = (time.time() - start) * 1000
        log_attempt(username or "", False, "missing_totp", latency)
        return jsonify({"success": False}), 200

    if username not in USERS:
        latency = (time.time() - start) * 1000
        log_attempt(username, False, "unknown_user", latency)
        return jsonify({"success": False}), 200

    user = USERS[username]

    if not user.get("totp_secret"):
        latency = (time.time() - start) * 1000
        log_attempt(username, False, "totp_not_enabled", latency)
        return jsonify({"success": False}), 200

    totp = pyotp.TOTP(user["totp_secret"])

    if not totp.verify(str(totp_code)):
        latency = (time.time() - start) * 1000
        log_attempt(username, False, "invalid_totp", latency)
        return jsonify({"success": False}), 200

    # TOTP תקין
    ATTEMPTS[username] = 0
    latency = (time.time() - start) * 1000
    log_attempt(username, True, "totp_ok", latency)
    return jsonify({"success": True}), 200
# =====================================================
# RUN
# =====================================================
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)