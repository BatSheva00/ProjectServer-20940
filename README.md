# Comparative Analysis of Password Authentication Mechanisms

A research-based project exploring the effectiveness of various security defense mechanisms against Brute-Force and Password-Spraying attacks. Developed as the final project for **Advanced Information Security (Course 20940)** at The Open University of Israel.

---

## 🚀 Project Overview
This project provides a practical analysis of how different security layers—ranging from password hashing algorithms to multi-factor authentication—impact the resilience of a web authentication server.

### Key Features
*   **Authentication Engine:** Built with Flask, supporting modern hashing standards: **SHA-256, bcrypt, and Argon2**.
*   **Security Layering:** Implements "Pepper" (secret key extension), Rate Limiting, CAPTCHA, and TOTP.
*   **Experimental Framework:** 10 controlled, automated experiments testing system response under active attack simulations.
*   **Performance Metrics:** Analysis of security trade-offs between system overhead and attack mitigation.

---

## 🎥 Project Demonstration
You can watch the full presentation and technical breakdown in the project's video gallery:

* **[Watch Project Walkthrough (Part 1 & 2)](https://drive.google.com/drive/folders/1lyo7kn0VHuKe9BRAJ6-1qP8p7sCVlqGd?usp=drive_link)**

*The videos cover the entire project lifecycle, including the server architecture, code structure, and the analysis of the 10 security experiments performed.*

---

## 🔬 Research Insights
The experiments demonstrated that single-layered security is insufficient against modern automated threats.
*   **Strong Hashing** (Argon2) is essential but not enough to stop online brute-forcing.
*   **Rate Limiting & Account Lockout** significantly slow down attacks but require careful tuning to avoid usability issues.
*   **Multi-Factor Authentication (TOTP)** was identified as the most effective defense mechanism, providing the highest security threshold.

---

## 🛠 Tech Stack
*   **Language:** Python
*   **Web Framework:** Flask
*   **Security Libraries:** `bcrypt`, `argon2-cffi`, `flask-limiter`
*   **Development Tools:** Git, VS Code

---

## 📜 Academic Credits
This project was completed in 2026 under the  Information Security course (20940) at The Open University of Israel.

---
*Developed for research and educational purposes.*

