import getpass
import json

from urllib.request import Request, urlopen
from urllib.error import HTTPError

BASE_URL = "http://127.0.0.1:8001/api/v1"

passed = 0
failed = 0


def request(method, path, data=None, token=None):
    headers = {
        "Content-Type": "application/json"
    }

    if token is not None:
        headers["Authorization"] = f"Bearer {token}"

    req = Request(
        BASE_URL + path,
        data=json.dumps(data).encode()
        if data is not None else None,
        headers=headers,
        method=method
    )

    try:
        with urlopen(req, timeout=45) as response:
            return response.status, json.loads(response.read())

    except HTTPError as exc:
        return exc.code, json.loads(exc.read())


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

    # Kimlik dogrulamasiz erisim

    status, body = request("GET", "/auth/me")
    check("Unauthenticated user", status == 401)

    status, body = request("GET", "/stix/versions")
    check("Unauthenticated STIX list", status == 401)

    status, body = request("GET", "/stix/versions/26705")
    check("Unauthenticated STIX detail", status == 401)

    status, body = request("GET", "/stix/search")
    check("Unauthenticated STIX search", status == 401)

    # Kullanici girisi

    status, body = request("POST", "/auth/login", {
        "email": "demo@example.invalid",
        "password": password
    })

    check("Login", status == 200)

    if status != 200:
        raise SystemExit("Login failed. Test stopped.")

    token = body["access_token"]

    try:

        # Kullanici kimligi

        status, body = request(
            "GET", "/auth/me", token=token
        )

        check(
            "Authenticated identity",
            status == 200
            and body.get("user_id") == 1
            and body.get("organization_id") == 1
            and body.get("authenticated") is True
        )

        # STIX listeleme

        status, body = request(
            "GET",
            "/stix/versions?limit=5",
            token=token
        )

        check(
            "STIX list",
            status == 200
            and body.get("count") == 1
            and len(body.get("items", [])) == 1
            and body["items"][0]["version_id"] == 26705
        )

        # STIX detay

        status, body = request(
            "GET",
            "/stix/versions/26705",
            token=token
        )

        check(
            "Allowed STIX detail",
            status == 200
            and body.get("version_id") == 26705
            and body.get("object_type") == "marking-definition"
            and body.get("payload", {}).get("id")
            == body.get("stix_id")
        )

        # Erisimi engellenen kayitlar

        for version_id in [4, 5, 6]:

            status, body = request(
                "GET",
                f"/stix/versions/{version_id}",
                token=token
            )

            check(
                f"Restricted version {version_id}",
                status == 404
            )

        # Olmayan kayit

        status, body = request(
            "GET",
            "/stix/versions/999999999",
            token=token
        )

        check("Nonexistent version", status == 404)

        # Arama ve filtreleme

        search_tests = [
            ("General search", "?limit=5", 1),
            ("Type filter", "?object_type=marking-definition", 1),
            ("Restricted type", "?object_type=malware", 0),
            ("STIX ID search", "?q=fa42a846", 1),
            ("No matching result", "?q=xyz123abc", 0)
        ]

        for name, query, expected_count in search_tests:

            status, body = request(
                "GET",
                "/stix/search" + query,
                token=token
            )

            check(
                name,
                status == 200
                and body.get("count") == expected_count
                and len(body.get("items", [])) == expected_count
            )

        # Parametre dogrulamasi

        for path in [
            "/stix/search?limit=101",
            "/stix/search?limit=0",
            "/stix/versions?limit=101",
            "/stix/versions?limit=0",
            "/stix/versions/0"
        ]:

            status, body = request(
                "GET", path, token=token
            )

            check(
                f"Validation: {path}",
                status == 422
            )

    finally:

        # Oturum sonlandirma

        status, body = request(
            "POST", "/auth/logout", token=token
        )

        check("Logout", status == 200)

    # Iptal edilen token ile yeniden erisim

    for path in [
        "/auth/me",
        "/stix/versions",
        "/stix/versions/26705",
        "/stix/search"
    ]:

        status, body = request(
            "GET", path, token=token
        )

        check(
            f"Revoked token: {path}",
            status == 401
        )

    print("\n========== TEST SUMMARY ==========")
    print("Total :", passed + failed)
    print("Passed:", passed)
    print("Failed:", failed)

    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()