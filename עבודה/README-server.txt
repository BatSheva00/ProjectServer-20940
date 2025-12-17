
שרת אימות - קורס 20940 (רק צד השרת)

קבצים:
 main.py  קוד השרת (Flask)
 config.json   (hash_mode, rate_limit, lockout, captcha, totp, seed_group וכו')
 users.json - משתמשים
 log.attempts.jsonl - קובץ לוגים שנוצר אוטומטית בזמן ריצה

איך להריץ (בפייתון):

1. התקנת חבילות:
   pip install flask bcrypt argon2-cffi pyotp

2. הגדרת pepper (חובה לפי המטלה), לדוגמה ב-Windows:
   set APP_PEPPER=SomeSecretPepperValue


3. הרצת השרת:
   python main.py
3.1. הרצת לקוח
לפתוח CMD חדש מSTART
להריץ;
curl http://127.0.0.1:5000

בדיקת התחברות בסיסית לראות שהשרת עובד:
curl -X POST http://127.0.0.1:5000/login ^
  -H "Content-Type: application/json" ^
  -d "{\"username\":\"user1\",\"password\":\"123456\"}"

אמור להחזיר אם הצליח או לא לפי המשתמש והסיסמא.



4. נקודות קצה:
   POST /register      - יצירת משתמש חדש
   POST /login         - התחברות בסיסמא
   POST /login_totp    - התחברות בסיסמא + TOTP
   GET  /admin/get_captcha_token?group_seed=535478569  - קבלת טוקן CAPTCHA תקף

5. בכל ניסיון אימות (register/login/login_totp) נרשם לוג בשורה אחת בתוך log.attempts.jsonl
   עם השדות:
   - timestamp
   - username
   - hash_mode
   - protection_flags
   - result
   - latency_ms
   - seed_group

הסיסמאות חולקו לשלוש רמות:
- חלשות = קצרות (4–6 תווים), ללא סימנים, וקלות לניחוש (10 משתמשים)
- בינוניות = 7–10 תווים, שילוב אותיות+ספרות, לא אקראיות לחלוטין (10 משתמשים)
-  חזקות = 12+ תווים, כוללות אותיות גדולות/קטנות, ספרות וסימנים (10 משתמשים)
- +### משתמש עם GROUP_SEED
# סיסמה = ה־XOR של שני מספרי הת"ז: 328792759 ו־208812958.
# group_seed = 535478569 -> user08 

