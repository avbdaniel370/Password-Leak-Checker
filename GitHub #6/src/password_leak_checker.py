#!/usr/bin/env python3
"""
Password Leak Checker (Local)

Checks whether a password appears in a local leak database (hashed entries).
Also computes entropy and gives a simple strength score and recommendations.

Usage examples:
  python src/password_leak_checker.py --init-db
  python src/password_leak_checker.py --check "P@ssw0rd123"
  python src/password_leak_checker.py --check-file pwds.txt

This tool never sends any password to the internet.
Everything is local and offline.
"""

import argparse, hashlib, os
from math import log2

BASE_DIR = os.path.join(os.path.dirname(__file__), '..', 'data')
DB_SHA1 = os.path.join(BASE_DIR, 'leak_hashes_sha1.txt')


def sha1_hex(s: str) -> str:
    return hashlib.sha1(s.encode('utf-8')).hexdigest().upper()


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode('utf-8')).hexdigest().upper()


def load_db(path: str) -> set:
    if not os.path.exists(path):
        return set()
    with open(path, 'r', encoding='utf-8') as f:
        return {line.strip().upper() for line in f if line.strip()}


def create_sample_db(path: str):
    sample_passwords = [
        '123456', 'password', '12345678', 'qwerty', 'abc123',
        'password1', 'P@ssw0rd', 'letmein', 'admin', 'welcome'
    ]
    with open(path, 'w', encoding='utf-8') as f:
        for pw in sample_passwords:
            f.write(sha1_hex(pw) + "\n")
    print(f"Base de datos creada en: {path}")


def password_entropy(pw: str) -> float:
    if not pw:
        return 0.0

    charset = 0
    if any(c.islower() for c in pw): charset += 26
    if any(c.isupper() for c in pw): charset += 26
    if any(c.isdigit() for c in pw): charset += 10
    if any(not c.isalnum() for c in pw): charset += 32

    if charset == 0:
        charset = 94

    return len(pw) * log2(charset)


def strength_score(entropy_value: float):
    if entropy_value < 28: return 1, "Muy débil"
    if entropy_value < 36: return 2, "Débil"
    if entropy_value < 60: return 3, "Moderada"
    if entropy_value < 90: return 4, "Fuerte"
    return 5, "Muy fuerte"


def check_password_local(pw: str, db: set):
    h1 = sha1_hex(pw)
    h2 = sha256_hex(pw)
    found = h1 in db
    ent = password_entropy(pw)
    score, label = strength_score(ent)

    return {
        "password": pw,
        "sha1": h1,
        "sha256": h2,
        "found_in_db": found,
        "entropy": ent,
        "score": score,
        "label": label
    }


def print_report(result: dict):
    print("-" * 50)
    print(f"Password: {result['password']}")
    print(f"SHA1: {result['sha1']}")
    print(f"SHA256: {result['sha256']}")
    print(f"Aparece en DB local: {result['found_in_db']}")
    print(f"Entropía estimada: {result['entropy']:.2f} bits")
    print(f"Seguridad: {result['score']} ({result['label']})")
    print("-" * 50)


def check_file(path: str, db: set):
    if not os.path.exists(path):
        print("Archivo no encontrado:", path)
        return
    
    with open(path, 'r', encoding='utf-8') as f:
        for line in f:
            pw = line.strip()
            if pw:
                print_report(check_password_local(pw, db))


def main():
    parser = argparse.ArgumentParser(description="Password Leak Checker (Local)")
    parser.add_argument("--init-db", action="store_true", help="Crear base de datos de ejemplo")
    parser.add_argument("--db-path", default=DB_SHA1)
    parser.add_argument("--check", "-c", help="Comprobar una contraseña")
    parser.add_argument("--check-file", "-f", help="Comprobar contraseñas desde archivo")

    args = parser.parse_args()

    if args.init_db:
        create_sample_db(args.db_path)
        return

    db = load_db(args.db_path)

    if args.check:
        print_report(check_password_local(args.check, db))
        return

    if args.check_file:
        check_file(args.check_file, db)
        return

    parser.print_help()


if __name__ == "__main__":
    main()
