import getpass
import secrets
from urllib.parse import urlencode

from api.test_api import request

passed = 0
failed = 0


def check(name, condition):
    global passed, failed

    if condition:
        passed += 1
        print(f"PASS: {name}")
    else:
        failed += 1
        print(f"FAIL: {name}")


def main():
    password = getpass.getpass("Uygulama parolasi: ")

    # Sahte token

    fake_token = secrets.token_urlsafe(32)

    for path in [
        "/auth/me",
        "/stix/versions",
        "/stix/versions/26705",
        "/stix/search"
    ]:
        status, body = request(
            "GET", path, token=fake_token
        )

        check(
            f"Fake token: {path}",
            status == 401
        )

    # Yanlis parola

    status, body = request("POST", "/auth/login", {
        "email": "demo@example.invalid",
        "password": secrets.token_urlsafe(32)
    })

    check("Wrong password", status == 401)

    # Kayitli olmayan kullanici

    status, body = request("POST", "/auth/login", {
        "email": "unknown@example.invalid",
        "password": password
    })

    check("Unknown user", status == 401)

    # Iki bagimsiz oturum

    tokens = []

    try:

        for i in range(2):

            status, body = request("POST", "/auth/login", {
                "email": "demo@example.invalid",
                "password": password
            })

            check(f"Session {i + 1} login", status == 200)

            if status != 200:
                raise SystemExit(
                    f"Login failed: HTTP {status}"
                )

            tokens.append(body["access_token"])

        token_a, token_b = tokens

        check("Distinct tokens", token_a != token_b)

        for i, token in enumerate(tokens, 1):

            status, body = request(
                "GET", "/auth/me", token=token
            )

            check(
                f"Session {i} active",
                status == 200
                and body.get("user_id") == 1
            )

        # SQL ozel karakterlerinin metin olarak islenmesi

        query = urlencode({
            "q": "' OR 1=1 --",
            "limit": 5
        })

        status, body = request(
            "GET",
            "/stix/search?" + query,
            token=token_a
        )

        check(
            "Parameterized search",
            status == 200
            and body.get("count") == 0
            and body.get("items") == []
        )

        # Birinci oturumu kapat

        status, body = request(
            "POST", "/auth/logout", token=token_a
        )

        check("Session A logout", status == 200)

        status, body = request(
            "GET", "/auth/me", token=token_a
        )

        check("Session A revoked", status == 401)

        # Ikinci oturum hala calismali

        status, body = request(
            "GET", "/auth/me", token=token_b
        )

        check("Session B unaffected", status == 200)

        # Ikinci oturumu kapat

        status, body = request(
            "POST", "/auth/logout", token=token_b
        )

        check("Session B logout", status == 200)

        status, body = request(
            "GET", "/auth/me", token=token_b
        )

        check("Session B revoked", status == 401)

    finally:

        for token in tokens:
            request(
                "POST", "/auth/logout", token=token
            )

    print("\n========== SECURITY SUMMARY ==========")
    print("Total :", passed + failed)
    print("Passed:", passed)
    print("Failed:", failed)

    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()