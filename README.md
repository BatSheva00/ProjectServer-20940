# ProjectServer-20940

**Comparative Analysis of Password-Based Authentication Mechanisms**  
קורס 20940 - אבטחת המרחב המקוון | האוניברסיטה הפתוחה

---

## על הפרויקט

פרויקט מחקרי-מעשי שבו פיתחתי **שרת אימות ב-Flask** וביצעתי **10 ניסויים מבוקרים** להשוואת מנגנוני הגנה שונים מפני התקפות **Brute Force** ו-**Password Spraying**.

המטרה: להבין בפועל - לא רק בתיאוריה - מה עובד ומה לא כשמגנים על מערכת אימות מבוססת סיסמה.

### מה בניתי

| רכיב | תיאור |
|------|--------|
| **שרת אימות** | Flask API עם תמיכה ב-SHA-256, bcrypt, Argon2, Pepper, Rate Limit, Lockout, CAPTCHA ו-TOTP |
| **סקריפטי תקיפה** | Brute Force ו-Password Spraying לבדיקה מבוקרת מול השרת |
| **10 ניסויים** | כל ניסוי עם קונפיגורציה, לוגי שרת/תוקף וסיכום תוצאות |
| **ניתוח מסכם** | מסקנות מבוססות נתונים על יעילות כל מנגנון הגנה |

### מסקנות עיקריות

1. **אלגוריתם גיבוב חזק לבדו** - לא מספיק נגד תקיפות אונליין
2. **Rate Limit / Lockout** - יעילים רק בהגדרות נכונות; Password Spraying עוקף הגנות per-user
3. **CAPTCHA** - עוצר אוטומציה ביעילות
4. **TOTP (2FA)** - ההגנה החזקה ביותר: חוסם גם כשהסיסמה נחשפה
5. **הגנה אפקטיבית = שילוב מנגנונים**

---

## מבנה הפרויקט

```
ProjectServer-20940/
├── server/                  # קוד השרת (Flask)
│   ├── main.py              # לוגיקת אימות והגנות
│   ├── config.json          # הגדרות ניסוי (hash, rate limit, captcha, totp...)
│   ├── users.json           # 30 משתמשי בדיקה (חלש / בינוני / חזק)
│   └── README.md            # הוראות הרצה מפורטות
│
├── experiments/             # ניסויים, תקיפות ותוצאות
│   ├── attacker_bruteforce.py
│   ├── attacker_password_spray.py
│   ├── 01_SHA256_SALT/ ... 10_SHA256_SALT_TOTP/
│   ├── wordlists/
│   └── README.md            # מפת הניסויים ותוצאות
│
├── docs/
│   └── assignment.pdf       # מטלה תכנותית - קורס 20940
│
└── requirements.txt
```

---

## התחלה מהירה

### דרישות

- Python 3.10+
- pip

### התקנה

```bash
pip install -r requirements.txt
```

### הרצת השרת

```bash
cd server
set APP_PEPPER=SomeSecretPepperValue   # Windows - נדרש כש-use_pepper: true
python main.py
```

השרת עולה ב-`http://127.0.0.1:5000`

### בדיקה מהירה

```bash
curl -X POST http://127.0.0.1:5000/login ^
  -H "Content-Type: application/json" ^
  -d "{\"username\":\"user01\",\"password\":\"123456\"}"
```

### הרצת ניסוי תקיפה

```bash
cd experiments
python attacker_bruteforce.py
```

> לפני הרצה: עדכני את `config.json` בשרת לפי הקונפיגורציה של הניסוי הרצוי (ראו `experiments/<שם-ניסוי>/summary.txt`).

---

## API Endpoints

| Method | Endpoint | תיאור |
|--------|----------|--------|
| `POST` | `/login` | התחברות בסיסמה |
| `POST` | `/login_totp` | אימות TOTP (שלב שני) |
| `GET` | `/admin/get_captcha_token?group_seed=...` | קבלת טוקן CAPTCHA (לניסויים) |

כל ניסיון אימות נרשם ב-`server/log.attempts.jsonl` עם: timestamp, username, hash_mode, protection_flags, result, latency_ms, seed_group.

---

## ניסויים (10)

| # | שם | מה נבדק |
|---|-----|---------|
| 01 | SHA256 + Salt | בסיס - ללא הגנות |
| 02 | SHA256 + Salt + Pepper | השפעת Pepper על תקיפה אונליין |
| 03 | bcrypt | גיבוב איטי |
| 04 | Argon2 | גיבוב מודרני |
| 05 | SHA256 + Rate Limit | הגבלת קצב (per user) |
| 06 | SHA256 + Lockout | נעילת חשבון |
| 07 | SHA256 + Pepper + Rate Limit | שילוב Pepper + Rate Limit |
| 08 | bcrypt + Rate Limit | bcrypt עם הגבלת קצב |
| 09 | SHA256 + CAPTCHA | הגנה מפני אוטומציה |
| 10 | SHA256 + TOTP | אימות דו-שלבי |

פרטים מלאים, לוגים ומסקנות: [`experiments/README.md`](experiments/README.md)

---

## טכנולוגיות

![Python](https://img.shields.io/badge/Python-3.10+-blue)
![Flask](https://img.shields.io/badge/Flask-API-green)
![Security](https://img.shields.io/badge/Focus-Cybersecurity-red)

- **Flask** - שרת HTTP
- **bcrypt / Argon2** - גיבוב סיסמאות
- **pyotp** - TOTP (2FA)
- **requests** - סקריפטי תקיפה לבדיקה

---

## מדיה ותיעוד

- **וידאו הסבר** (שרת + ניסויים): [Google Drive](https://drive.google.com/drive/folders/1lyo7kn0VHuKe9BRAJ6-1qP8p7sCVlqGd?usp=drive_link)
- **מטלה מקורית**: [`docs/assignment.pdf`](docs/assignment.pdf)
- **סיכום מלא של כל הניסויים**: [`experiments/סיכום ניסויים 1.txt`](experiments/סיכום%20ניסויים%201.txt)

---

## הערות חשובות

- הפרויקט נועד **למטרות לימוד ומחקר** בלבד - לא לשימוש בפרודקשן
- סיסמאות המשתמשים הן **סינתטיות** לצורך הניסוי
- רשימות הסיסמאות מ-[SecLists](https://github.com/danielmiessler/SecLists) - לבדיקה מבוקרת בלבד

---

**מחברת:** Bat Sheva | [GitHub](https://github.com/BatSheva00)
