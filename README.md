# EntroShield — Password Entropy & Pattern Risk Analyzer
<img width="1361" height="585" alt="image" src="https://github.com/user-attachments/assets/971855c3-f79c-4a84-b3b8-5ff8a074f4b2" />


A privacy-preserving Cyber Security web application built with **Python, Flask, SQLite, HTML5, CSS3, JavaScript, and Bootstrap 5** for evaluating credential strength, detecting predictable patterns, estimating offline brute-force crack times, and recording masked audit logs without storing plaintext passwords.

## Quick Start (Windows / VS Code / IBM Bob)

1. Open the extracted project folder in **VS Code** (with **IBM Bob**).
2. Open the integrated terminal and run:
   ```bat
   python -m venv venv
   venv\Scripts\activate
   pip install -r requirements.txt
   python app.py
   ```
3. Open your browser at `http://127.0.0.1:5000`.

## Security & Scope Notes
- Plaintext passwords are never stored in SQLite; only masked metadata, length, a non-reversible SHA-256 fingerprint tag, entropy bits, score, crack-time estimate, and findings are saved.
- Offline crack-time estimates are mathematical approximations based on character pool size and a hypothetical 10 billion guesses/sec rate.
- High password entropy does not protect against phishing, credential stuffing from breached services, or malware/keyloggers. Always pair strong unique passphrases with Multi-Factor Authentication (MFA).
