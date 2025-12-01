
from flask import Flask, request, jsonify
import json, os, time, hashlib, secrets
from datetime import datetime

import bcrypt
from argon2 import PasswordHasher, Type
import pyotp

# שרת האימות לפי דרישות המטלה 
# נקודות קצה -  register, /login, /login_totp 
# תמיכה במצבי אכסון ססמאות הניתנים להגדרה SHA-256+salt, bcrypt(c=12), Argon2id(time=1, memory=64MB, parallelism=1)
#תמיכה בוויסותים - rate_limit, lockout, CAPTCHA (סימולציה), TOTP, pepper מה-ENV
#  רישום כל נסיון אימות - לוגים JSON lines 
app = Flask(__name__)

with open("config.json", encoding="utf-8") as f: #טעינת קובף קונפיג שקובע את סוג הHASH ובחירת הוויסותים(כיבוי או הדלקה) 
    CONFIG = json.load(f)

with open("users.json", encoding="utf-8") as f: # ( כולל GROUP_SEED - טעינת שמות משתמש וסיסמאות ראשונית
    RAW_USERS = json.load(f)

PEPPER = os.environ.get(CONFIG.get("pepper_env_var", "APP_PEPPER"), "DEMO_PEPPER") #מגדירים אותו בזמן ריצה ולא פה

#פרמטרים ברירת מחדל מהנספח ךHASH
ph = PasswordHasher(
    time_cost=1,
    memory_cost=65536,
    parallelism=1,
    type=Type.ID
)

USERS = {} #לשמירת המשתמשים לאחר עיבוד
ATTEMPTS = {} #מספר נסיונות כושלים
LOCKED_UNTIL = {}#אם נחסם - מתי משתחרר
GLOBAL_ATTEMPTS = []


# (SHA ברירת מחדל)יצירת HASH לפי MODE שנבחר
def hash_password(password: str, salt: str, mode: str) -> str:
    combo = (password + salt + PEPPER).encode("utf-8")
    mode = mode.lower()
    if mode == "sha256":
        return hashlib.sha256(combo).hexdigest()
    elif mode == "bcrypt":
        return bcrypt.hashpw(combo, bcrypt.gensalt(rounds=12)).decode("utf-8")
    elif mode == "argon2":
        return ph.hash(combo)
    else:
        return hashlib.sha256(combo).hexdigest()
#אימות סיסמא נגד הHASH השמור
def verify_password(password: str, salt: str, stored_hash: str, mode: str) -> bool:
    combo = (password + salt + PEPPER).encode("utf-8")
    mode = mode.lower()
    if mode == "sha256":
        return hashlib.sha256(combo).hexdigest() == stored_hash
    elif mode == "bcrypt":
        try:
            return bcrypt.checkpw(combo, stored_hash.encode("utf-8"))
        except Exception:
            return False
    elif mode == "argon2":
        try:
            ph.verify(stored_hash, combo)
            return True
        except Exception:
            return False
    else:
        return False
#users.json -> יוצרים לכל משתמש SALT אקראי, HASH לפי הקונפיג ו-TOTP אקראי
for u in RAW_USERS:
    username = u["username"]
    raw_pw = u["password"]
    salt = secrets.token_hex(8)
    totp_secret = pyotp.random_base32()
    USERS[username] = {
        "salt": salt,
        "hash": hash_password(raw_pw, salt, CONFIG["hash_mode"]),
        "totp_secret": totp_secret,
    }

LOG_FILE = "log.attempts.jsonl" #קובץ הלוגים

#כתיבת כל נסיון ללוג שלנו
def log_attempt(username: str, result: bool, protection_flags: str, latency_ms: float):
    entry = {
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "username": username,
        "hash_mode": CONFIG["hash_mode"],
        "protection_flags": protection_flags,
        "result": result,
        "latency_ms": latency_ms,
        "seed_group": CONFIG["seed_group"],
    }
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
#ניקוי נסיונות ישנים מעל דקה
def clean_global_attempts(now: float):
    one_minute_ago = now - 60.0
    while GLOBAL_ATTEMPTS and GLOBAL_ATTEMPTS[0] < one_minute_ago:
        GLOBAL_ATTEMPTS.pop(0)
#בדיקה אם השרת הגיע למגבלת נסיונות לדקה
def is_global_rate_limited(now: float) -> bool:
    if not CONFIG.get("rate_limit", True):
        return False
    clean_global_attempts(now)
    return len(GLOBAL_ATTEMPTS) >= CONFIG.get("max_attempts_per_minute", 100)

#רישום משתמש חדש
@app.route("/register", methods=["POST"])
def register():
    start = time.time()
    data = request.get_json(force=True, silent=True) or {}
    username = data.get("username")
    password = data.get("password")

#בדיקה בסיסית לקלט
    if not username or not password:
        latency_ms = (time.time() - start) * 1000.0
        log_attempt(username or "", False, "invalid_input", latency_ms)
        return jsonify({"error": "missing_username_or_password"}), 400
#למניעת כפילויות
    if username in USERS:
        latency_ms = (time.time() - start) * 1000.0
        log_attempt(username, False, "already_exists", latency_ms)
        return jsonify({"error": "user_exists"}), 400

#יצירת salt, hash ,TOTPsecret חדשים
    salt = secrets.token_hex(8)
    pw_hash = hash_password(password, salt, CONFIG["hash_mode"])
    totp_secret = pyotp.random_base32()

    USERS[username] = {
        "salt": salt,
        "hash": pw_hash,
        "totp_secret": totp_secret,
    }

    latency_ms = (time.time() - start) * 1000.0
    log_attempt(username, True, "register", latency_ms)
    return jsonify({"status": "ok", "totp_secret": totp_secret})

#אימות סיסמא בלבד ספירת נסיונות
@app.route("/login", methods=["POST"])
def login():
    start = time.time()
    data = request.get_json(force=True, silent=True) or {}
    username = data.get("username")
    password = data.get("password")

    now = time.time()
    GLOBAL_ATTEMPTS.append(now)

    if is_global_rate_limited(now):
        latency_ms = (time.time() - start) * 1000.0
        log_attempt(username or "", False, "global_rate_limited", latency_ms)
        return jsonify({"error": "rate_limited"}), 429

    if not username or username not in USERS:
        latency_ms = (time.time() - start) * 1000.0
        log_attempt(username or "", False, "unknown_user", latency_ms)
        return jsonify({"success": False}), 200

    if CONFIG.get("lockout", True) and username in LOCKED_UNTIL:
        if LOCKED_UNTIL[username] > now:
            latency_ms = (time.time() - start) * 1000.0
            log_attempt(username, False, "locked", latency_ms)
            return jsonify({"locked": True}), 200
        else:
            del LOCKED_UNTIL[username]

    user_attempts = ATTEMPTS.get(username, 0)
    if CONFIG.get("captcha", True) and user_attempts >= CONFIG.get("captcha_threshold", 5):
        latency_ms = (time.time() - start) * 1000.0
        log_attempt(username, False, "captcha_required", latency_ms)
        return jsonify({"captcha_required": True, "captcha_token": "DUMMY_TOKEN"}), 200

    salt = USERS[username]["salt"]
    stored_hash = USERS[username]["hash"]
    success = verify_password(password or "", salt, stored_hash, CONFIG["hash_mode"])

    if success:
        ATTEMPTS[username] = 0
        latency_ms = (time.time() - start) * 1000.0
        log_attempt(username, True, "", latency_ms)
        return jsonify({"success": True}), 200
    else:
        user_attempts = ATTEMPTS.get(username, 0) + 1
        ATTEMPTS[username] = user_attempts

        flags = ""
        if CONFIG.get("lockout", True) and user_attempts >= CONFIG.get("user_lockout_threshold", 10):
            LOCKED_UNTIL[username] = now + CONFIG.get("user_lockout_seconds", 60)
            flags = "lockout"

        latency_ms = (time.time() - start) * 1000.0
        log_attempt(username, False, flags, latency_ms)
        return jsonify({"success": False}), 200

@app.route("/login_totp", methods=["POST"])
def login_totp():
    start = time.time()
    data = request.get_json(force=True, silent=True) or {}
    username = data.get("username")
    password = data.get("password")
    totp_code = data.get("totp_code")

    now = time.time()
    GLOBAL_ATTEMPTS.append(now)

    if is_global_rate_limited(now):
        latency_ms = (time.time() - start) * 1000.0
        log_attempt(username or "", False, "global_rate_limited", latency_ms)
        return jsonify({"error": "rate_limited"}), 429

    if not username or username not in USERS:
        latency_ms = (time.time() - start) * 1000.0
        log_attempt(username or "", False, "unknown_user", latency_ms)
        return jsonify({"success": False}), 200

    salt = USERS[username]["salt"]
    stored_hash = USERS[username]["hash"]
    if not verify_password(password or "", salt, stored_hash, CONFIG["hash_mode"]):
        latency_ms = (time.time() - start) * 1000.0
        log_attempt(username, False, "wrong_pw", latency_ms)
        return jsonify({"success": False}), 200

    totp = pyotp.TOTP(USERS[username]["totp_secret"])
    if not totp.verify(str(totp_code or "")):
        latency_ms = (time.time() - start) * 1000.0
        log_attempt(username, False, "invalid_totp", latency_ms)
        return jsonify({"success": False}), 200

    latency_ms = (time.time() - start) * 1000.0
    log_attempt(username, True, "totp_ok", latency_ms)
    return jsonify({"success": True}), 200

@app.route("/admin/get_captcha_token", methods=["GET"])
def get_captcha_token():
    seed_param = request.args.get("group_seed")
    try:
        seed_val = int(seed_param)
    except (TypeError, ValueError):
        return jsonify({"error": "invalid_group_seed"}), 400

    if seed_val != CONFIG["seed_group"]:
        return jsonify({"error": "group_seed_mismatch"}), 403

    return jsonify({"captcha_token": "DUMMY_TOKEN"}), 200

#הפעלת השרת
if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
