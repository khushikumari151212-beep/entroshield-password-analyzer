import hashlib
import math
import re

COMMON_PASSWORDS = {
    "password", "password123", "123456", "12345678", "123456789", "1234567890",
    "qwerty", "qwerty123", "abc123", "admin", "admin123", "letmein", "welcome",
    "iloveyou", "monkey", "dragon", "sunshine", "master", "pass@123", "india@123"
}

KEYBOARD_SEQUENCES = [
    "qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", "0987654321"
]


def _estimate_charset_size(pw: str) -> int:
    pool = 0
    if re.search(r"[a-z]", pw):
        pool += 26
    if re.search(r"[A-Z]", pw):
        pool += 26
    if re.search(r"\d", pw):
        pool += 10
    if re.search(r"[^a-zA-Z0-9]", pw):
        pool += 32
    return pool


def _format_crack_time(guesses_per_sec: float, total_combinations: float) -> str:
    if total_combinations <= 1:
        return "Instant (< 1 second)"
    seconds = total_combinations / (2.0 * guesses_per_sec)
    if seconds < 1:
        return "Less than 1 second"
    if seconds < 60:
        return f"~{int(seconds)} seconds"
    minutes = seconds / 60
    if minutes < 60:
        return f"~{int(minutes)} minutes"
    hours = minutes / 60
    if hours < 24:
        return f"~{int(hours)} hours"
    days = hours / 24
    if days < 365:
        return f"~{int(days)} days"
    years = days / 365.25
    if years < 1_000_000:
        return f"~{years:,.1f} years"
    if years < 1_000_000_000:
        return f"~{years / 1_000_000:,.2f} million years"
    return "Centuries (Practically infeasible)"


def analyze_password(password: str) -> dict:
    if not isinstance(password, str) or len(password) == 0:
        return {
            "valid": False,
            "error": "Please enter a non-empty password to analyze."
        }

    length = len(password)
    has_lower = bool(re.search(r"[a-z]", password))
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"\d", password))
    has_special = bool(re.search(r"[^a-zA-Z0-9]", password))

    charset_size = _estimate_charset_size(password)
    raw_entropy = length * math.log2(charset_size) if charset_size > 0 else 0.0

    penalties = 0.0
    findings = []
    suggestions = []

    lower_pw = password.lower()

    if lower_pw in COMMON_PASSWORDS or any(word in lower_pw for word in ["password", "admin", "qwerty", "letmein"]):
        penalties += 28
        findings.append("Matches or contains a common or frequently guessed password pattern.")
        suggestions.append("Avoid dictionary words and common defaults like 'password' or 'admin'.")

    if re.search(r"(.)\1{2,}", password):
        penalties += 12
        findings.append("Contains 3 or more identical consecutive characters.")
        suggestions.append("Avoid repeating the same character consecutively.")

    has_seq = False
    for i in range(len(lower_pw) - 2):
        chunk = lower_pw[i:i + 3]
        if chunk.isalpha() and (
            ord(chunk[1]) - ord(chunk[0]) == 1 and ord(chunk[2]) - ord(chunk[1]) == 1
        ):
            has_seq = True
            break
        if chunk.isdigit() and (
            int(chunk[1]) - int(chunk[0]) == 1 and int(chunk[2]) - int(chunk[1]) == 1
        ):
            has_seq = True
            break

    has_keyboard = any(
        lower_pw[i:i + 4] in seq or lower_pw[i:i + 4] in seq[::-1]
        for seq in KEYBOARD_SEQUENCES
        for i in range(max(0, len(lower_pw) - 3))
    )

    if has_seq or has_keyboard:
        penalties += 15
        findings.append("Contains sequential characters or keyboard walk patterns (e.g., 123, abc, qwerty).")
        suggestions.append("Replace sequential or keyboard walk patterns with random words or characters.")

    if length < 8:
        findings.append("Password length is shorter than an 8-character minimum baseline.")
        suggestions.append("Increase length to at least 12-16 characters.")
    elif length < 12:
        suggestions.append("Consider using 14+ characters or a multi-word passphrase for stronger protection.")

    if not has_upper:
        suggestions.append("Add uppercase letters (A-Z).")
    if not has_lower:
        suggestions.append("Add lowercase letters (a-z).")
    if not has_digit:
        suggestions.append("Add numbers (0-9).")
    if not has_special:
        suggestions.append("Add special symbols (e.g., @, #, $, %, !).")

    effective_entropy = max(0.0, raw_entropy - penalties)
    score = int(min(100, max(0, round(effective_entropy * 1.15))))

    if length < 6:
        score = min(score, 20)
    elif length < 8:
        score = min(score, 40)

    if score >= 80:
        label = "Very Strong"
        badge_class = "strong"
    elif score >= 60:
        label = "Strong"
        badge_class = "good"
    elif score >= 35:
        label = "Moderate"
        badge_class = "moderate"
    else:
        label = "Weak"
        badge_class = "weak"

    combinations = (charset_size ** length) if charset_size > 0 else 1
    crack_time = _format_crack_time(1e10, float(combinations))

    if not findings:
        findings.append("No common dictionary, sequential, or obvious repetition patterns detected.")
    if not suggestions:
        suggestions.append("Strong structural entropy! Store it in a password manager and enable Multi-Factor Authentication (MFA).")

    digest_tag = hashlib.sha256(password.encode("utf-8")).hexdigest()[:8].upper()
    masked_display = f"{'*' * min(length, 10)} (len={length}, tag=#{digest_tag})"

    return {
        "valid": True,
        "length": length,
        "charset_size": charset_size,
        "checks": {
            "has_lower": has_lower,
            "has_upper": has_upper,
            "has_digit": has_digit,
            "has_special": has_special,
            "length_ok": length >= 8,
            "no_patterns": not (has_seq or has_keyboard)
        },
        "raw_entropy": round(raw_entropy, 2),
        "entropy_bits": round(effective_entropy, 2),
        "score": score,
        "strength_label": label,
        "badge_class": badge_class,
        "crack_time_estimate": crack_time,
        "findings": findings,
        "suggestions": suggestions,
        "password_mask": masked_display,
        "findings_text": " | ".join(findings)
    }
