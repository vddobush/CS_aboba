import base64
import hashlib
import hmac
import json

USER_PATH = "server/data/users.json"
user_file = json.load(open(USER_PATH, "r"))["users"]
print("Loaded user file")


def check_password(username: str, password: str) -> bool:
    user = next((u for u in user_file if u["username"] == username), None)
    if user is not None:
        stored_hash = user["password_hash"]
        algo = user.get("algorithm", "pbkdf2_sha256")

        # Prefer the hash prefix when possible
        if isinstance(stored_hash, str) and stored_hash.startswith("$argon2"):
            algo = "argon2"

        if algo == "pbkdf2_sha256":
            salt = base64.b64decode(user["salt"])
            try:
                stored = base64.b64decode(stored_hash)
            except Exception:
                return False

            iterations = int(user.get("iterations", 100000))
            derived = hashlib.pbkdf2_hmac(
                "sha256", password.encode(), salt, iterations
            )
            return hmac.compare_digest(derived, stored)

        if algo == "argon2":
            try:
                import argon2

                hasher = argon2.PasswordHasher()
                hasher.verify(stored_hash, password)
                return True
            except Exception:
                pass

    return False

