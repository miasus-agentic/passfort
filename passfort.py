#!/usr/bin/env python3
"""
passfort - Password Strength Analyzer & Generator

A CLI tool that analyzes password strength, calculates entropy,
generates secure passwords, and checks against common password lists.
"""

import argparse
import math
import os
import re
import secrets
import string
import sys
from collections import Counter
from typing import Tuple


# Common passwords (top 100 subset for demo)
COMMON_PASSWORDS = {
    "123456", "password", "12345678", "qwerty", "123456789", "12345",
    "1234", "111111", "1234567", "dragon", "123123", "baseball",
    "abc123", "football", "monkey", "letmein", "shadow", "master",
    "666666", "qwertyuiop", "123321", "mustang", "michael", "654321",
    "superman", "1qaz2wsx", "7777777", "121212", "000000", "qazwsx",
    "123qwe", "killer", "trustno1", "jordan", "jennifer", "zxcvbnm",
    "asdfgh", "hunter", "buster", "soccer", "harley", "batman",
    "andrew", "tigger", "sunshine", "iloveyou", "2000", "charlie",
    "robert", "thomas", "hockey", "ranger", "daniel", "starwars",
    "klaster", "112233", "george", "computer", "michelle", "jessica",
    "pepper", "1111", "zxcvbn", "555555", "11111111", "131313",
    "freedom", "777777", "pass", "maggie", "159753", "aaaaaa",
    "ginger", "princess", "joshua", "cheese", "amanda", "summer",
    "love", "ashley", "nicole", "chelsea", "biteme", "matthew",
    "access", "yankees", "987654321", "dallas", "austin", "thunder",
    "taylor", "matrix", "mobilemail", "admin", "passwd",
}


def calculate_entropy(password: str) -> float:
    """Calculate Shannon entropy of a password."""
    if not password:
        return 0.0
    freq = Counter(password)
    length = len(password)
    entropy = -sum(
        (count / length) * math.log2(count / length)
        for count in freq.values()
    )
    return entropy * length


def charset_size(password: str) -> int:
    """Determine the effective character set size."""
    size = 0
    if re.search(r'[a-z]', password):
        size += 26
    if re.search(r'[A-Z]', password):
        size += 26
    if re.search(r'[0-9]', password):
        size += 10
    if re.search(r'[^a-zA-Z0-9]', password):
        size += 33  # printable special chars
    return size


def check_patterns(password: str) -> list:
    """Check for common weak patterns."""
    issues = []

    if password.lower() in COMMON_PASSWORDS:
        issues.append("⚠  Found in common passwords list!")

    if re.match(r'^(.)\1+$', password):
        issues.append("⚠  All same characters")

    if re.match(r'^(012|123|234|345|456|567|678|789|890)', password):
        issues.append("⚠  Sequential numbers detected")

    if re.match(r'^(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)', password.lower()):
        issues.append("⚠  Sequential letters detected")

    if re.match(r'^(qwerty|asdf|zxcv|qazwsx)', password.lower()):
        issues.append("⚠  Keyboard pattern detected")

    if len(password) < 8:
        issues.append("⚠  Too short (< 8 characters)")

    if not re.search(r'[A-Z]', password):
        issues.append("ℹ  No uppercase letters")

    if not re.search(r'[a-z]', password):
        issues.append("ℹ  No lowercase letters")

    if not re.search(r'[0-9]', password):
        issues.append("ℹ  No digits")

    if not re.search(r'[^a-zA-Z0-9]', password):
        issues.append("ℹ  No special characters")

    return issues


def crack_time_estimate(entropy_bits: float, guesses_per_sec: float = 1e10) -> str:
    """Estimate time to crack given entropy and guesses/sec."""
    if entropy_bits <= 0:
        return "instant"
    total_guesses = 2 ** entropy_bits
    seconds = total_guesses / guesses_per_sec / 2  # average case

    if seconds < 1:
        return "instant"
    elif seconds < 60:
        return f"{seconds:.0f} seconds"
    elif seconds < 3600:
        return f"{seconds / 60:.0f} minutes"
    elif seconds < 86400:
        return f"{seconds / 3600:.1f} hours"
    elif seconds < 86400 * 365:
        return f"{seconds / 86400:.0f} days"
    elif seconds < 86400 * 365 * 1000:
        return f"{seconds / (86400 * 365):.0f} years"
    elif seconds < 86400 * 365 * 1e6:
        return f"{seconds / (86400 * 365 * 1000):.0f} thousand years"
    elif seconds < 86400 * 365 * 1e9:
        return f"{seconds / (86400 * 365 * 1e6):.0f} million years"
    else:
        return f"{seconds / (86400 * 365 * 1e9):.0f} billion+ years"


def strength_bar(score: int, width: int = 20) -> str:
    """Render a visual strength bar."""
    filled = int(score / 100 * width)
    empty = width - filled
    if score < 30:
        color_start, color_end = "\033[91m", "\033[0m"  # red
    elif score < 60:
        color_start, color_end = "\033[93m", "\033[0m"  # yellow
    elif score < 80:
        color_start, color_end = "\033[94m", "\033[0m"  # blue
    else:
        color_start, color_end = "\033[92m", "\033[0m"  # green
    return f"{color_start}{'█' * filled}{'░' * empty}{color_end}"


def analyze(password: str) -> dict:
    """Full password analysis."""
    entropy = calculate_entropy(password)
    csize = charset_size(password)
    patterns = check_patterns(password)

    # Score 0-100
    score = 0
    length = len(password)

    # Length scoring (up to 30 pts)
    score += min(length * 3, 30)

    # Character variety (up to 30 pts)
    if re.search(r'[a-z]', password):
        score += 7
    if re.search(r'[A-Z]', password):
        score += 8
    if re.search(r'[0-9]', password):
        score += 7
    if re.search(r'[^a-zA-Z0-9]', password):
        score += 8

    # Entropy bonus (up to 25 pts)
    score += min(int(entropy / 3), 25)

    # Uniqueness bonus (up to 15 pts)
    unique_ratio = len(set(password)) / max(length, 1)
    score += int(unique_ratio * 15)

    # Penalties
    penalty = len([p for p in patterns if p.startswith("⚠")]) * 15
    score = max(0, min(100, score - penalty))

    crack_time = crack_time_estimate(entropy)

    # Strength label
    if score < 20:
        label = "Very Weak"
    elif score < 40:
        label = "Weak"
    elif score < 60:
        label = "Fair"
    elif score < 80:
        label = "Strong"
    else:
        label = "Very Strong"

    return {
        "password": password,
        "length": length,
        "entropy": entropy,
        "charset_size": csize,
        "score": score,
        "label": label,
        "patterns": patterns,
        "crack_time": crack_time,
    }


def generate_password(
    length: int = 16,
    uppercase: bool = True,
    lowercase: bool = True,
    digits: bool = True,
    special: bool = True,
    exclude_chars: str = "",
    no_ambiguous: bool = False,
) -> str:
    """Generate a cryptographically secure password."""
    charset = ""
    required = []

    ambiguous = "Il1O0o"

    if lowercase:
        chars = string.ascii_lowercase
        if no_ambiguous:
            chars = "".join(c for c in chars if c not in ambiguous)
        charset += chars
        required.append(secrets.choice(chars))

    if uppercase:
        chars = string.ascii_uppercase
        if no_ambiguous:
            chars = "".join(c for c in chars if c not in ambiguous)
        charset += chars
        required.append(secrets.choice(chars))

    if digits:
        chars = string.digits
        if no_ambiguous:
            chars = "".join(c for c in chars if c not in ambiguous)
        charset += chars
        required.append(secrets.choice(chars))

    if special:
        chars = "!@#$%^&*()_+-=[]{}|;:,.<>?"
        charset += chars
        required.append(secrets.choice(chars))

    if exclude_chars:
        charset = "".join(c for c in charset if c not in exclude_chars)

    if not charset:
        print("Error: No character set selected", file=sys.stderr)
        sys.exit(1)

    # Generate remaining characters
    remaining = length - len(required)
    if remaining < 0:
        remaining = 0
        required = required[:length]

    password_chars = required + [secrets.choice(charset) for _ in range(remaining)]

    # Shuffle using Fisher-Yates via secrets
    password_list = list(password_chars)
    for i in range(len(password_list) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        password_list[i], password_list[j] = password_list[j], password_list[i]

    return "".join(password_list)


def print_analysis(result: dict, verbose: bool = False) -> None:
    """Pretty-print analysis results."""
    print()
    print(f"  Password: {'*' * len(result['password'])} ({result['length']} chars)")
    print(f"  Strength: {result['label']} [{result['score']}/100]")
    print(f"  {strength_bar(result['score'])}")
    print(f"  Entropy:  {result['entropy']:.1f} bits")
    print(f"  Charset:  {result['charset_size']} possible chars")
    print(f"  Crack @ 10B/s: {result['crack_time']}")

    if result["patterns"]:
        print()
        for pattern in result["patterns"]:
            print(f"  {pattern}")

    if verbose:
        print()
        print("  Entropy breakdown:")
        print(f"    - 26 lowercase letters")
        print(f"    - 26 uppercase letters")
        print(f"    - 10 digits")
        print(f"    - 33 special characters")
        print(f"    - Total charset: {result['charset_size']}")
        print(f"    - Max possible entropy: {result['length'] * math.log2(max(result['charset_size'], 1)):.1f} bits")

    print()


def cmd_analyze(args):
    """Analyze password(s)."""
    if args.password:
        passwords = [args.password]
    elif args.file:
        with open(args.file, "r") as f:
            passwords = [line.strip() for line in f if line.strip()]
    else:
        print("Enter password (input hidden won't work in pipe):")
        try:
            passwords = [input("> ")]
        except EOFError:
            print("No input provided.")
            return

    for pwd in passwords:
        result = analyze(pwd)
        print_analysis(result, verbose=args.verbose)


def cmd_generate(args):
    """Generate password(s)."""
    for _ in range(args.count):
        pwd = generate_password(
            length=args.length,
            uppercase=not args.no_uppercase,
            lowercase=not args.no_lowercase,
            digits=not args.no_digits,
            special=not args.no_special,
            exclude_chars=args.exclude or "",
            no_ambiguous=args.no_ambiguous,
        )
        if args.analyze:
            result = analyze(pwd)
            print(f"  Generated: {pwd}")
            print_analysis(result)
        else:
            print(pwd)


def cmd_batch(args):
    """Generate multiple passwords and show stats."""
    passwords = []
    for _ in range(args.count):
        pwd = generate_password(
            length=args.length,
            uppercase=not args.no_uppercase,
            lowercase=not args.no_lowercase,
            digits=not args.no_digits,
            special=not args.no_special,
            no_ambiguous=args.no_ambiguous,
        )
        passwords.append(pwd)

    entropies = [calculate_entropy(p) for p in passwords]
    scores = [analyze(p)["score"] for p in passwords]

    print(f"\n  Batch Generation: {args.count} passwords × {args.length} chars")
    print(f"  {'─' * 50}")
    print(f"  Entropy  — min: {min(entropies):.1f}  avg: {sum(entropies)/len(entropies):.1f}  max: {max(entropies):.1f}")
    print(f"  Score    — min: {min(scores)}  avg: {sum(scores)//len(scores)}  max: {max(scores)}")
    print(f"  {'─' * 50}")

    if args.show:
        for i, pwd in enumerate(passwords, 1):
            print(f"  [{i:3d}] {pwd}")
    print()


def main():
    parser = argparse.ArgumentParser(
        prog="passfort",
        description="🔐 passfort — Password Strength Analyzer & Generator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  passfort analyze "MyP@ssw0rd!"
  passfort generate -l 20 --analyze
  passfort generate -n 10 --show --batch
  passfort analyze -f passwords.txt -v
        """,
    )
    sub = parser.add_subparsers(dest="command")

    # Analyze
    p_analyze = sub.add_parser("analyze", help="Analyze password strength")
    p_analyze.add_argument("password", nargs="?", help="Password to analyze")
    p_analyze.add_argument("-f", "--file", help="File with passwords (one per line)")
    p_analyze.add_argument("-v", "--verbose", action="store_true", help="Verbose output")

    # Generate
    p_gen = sub.add_parser("generate", help="Generate secure password(s)")
    p_gen.add_argument("-l", "--length", type=int, default=16, help="Password length (default: 16)")
    p_gen.add_argument("-n", "--count", type=int, default=1, help="Number of passwords")
    p_gen.add_argument("--no-uppercase", action="store_true", help="Exclude uppercase")
    p_gen.add_argument("--no-lowercase", action="store_true", help="Exclude lowercase")
    p_gen.add_argument("--no-digits", action="store_true", help="Exclude digits")
    p_gen.add_argument("--no-special", action="store_true", help="Exclude special chars")
    p_gen.add_argument("--no-ambiguous", action="store_true", help="Exclude ambiguous chars (I,l,1,O,0,o)")
    p_gen.add_argument("--exclude", type=str, default="", help="Additional chars to exclude")
    p_gen.add_argument("--analyze", action="store_true", help="Also analyze generated password")
    p_gen.add_argument("--show", action="store_true", help="Show passwords in batch mode")

    # Batch
    p_batch = sub.add_parser("batch", help="Batch generate with statistics")
    p_batch.add_argument("-l", "--length", type=int, default=16, help="Password length")
    p_batch.add_argument("-n", "--count", type=int, default=100, help="Number of passwords")
    p_batch.add_argument("--no-uppercase", action="store_true")
    p_batch.add_argument("--no-lowercase", action="store_true")
    p_batch.add_argument("--no-digits", action="store_true")
    p_batch.add_argument("--no-special", action="store_true")
    p_batch.add_argument("--no-ambiguous", action="store_true")
    p_batch.add_argument("--show", action="store_true", help="Show all generated passwords")

    args = parser.parse_args()

    if args.command == "analyze":
        cmd_analyze(args)
    elif args.command == "generate":
        cmd_generate(args)
    elif args.command == "batch":
        cmd_batch(args)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
