import getpass
import secrets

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

    login_data = {
        "email": "demo@example.invalid",
        "password": password
    }

    # Ilk gecerli oturum

    status, body = request(
        "POST", "/auth/login", login_data
    )

    check("Initial login", status == 200)

    if status != 200:
        raise SystemExit("Initial login failed")

    old_token = body["access_token"]

    # Dort basarisiz giris denemesi

    for i in range(1, 5):

        status, body = request("POST", "/auth/login", {
            "email": "demo@example.invalid",
            "password": secrets.token_urlsafe(32)
        })

        check(
            f"Failed login attempt {i}",
            status == 401
        )

    # Altinci giris istegi engellenmeli

    status, body = request(
        "POST", "/auth/login", login_data
    )

    check("Rate limit enforced", status == 429)

    # Mevcut oturum etkilenmemeli

    status, body = request(
        "GET", "/auth/me", token=old_token
    )

    check(
        "Existing session unaffected",
        status == 200
    )

    print("\nRestart the Uvicorn server now.")
    input("Press ENTER after server startup: ")

    # Eski token artik gecersiz olmali

    status, body = request(
        "GET", "/auth/me", token=old_token
    )

    check(
        "Old token invalid after restart",
        status == 401
    )

    # Yeniden giris yapilabilmeli

    status, body = request(
        "POST", "/auth/login", login_data
    )

    check("Login after restart", status == 200)

    if status != 200:
        raise SystemExit("Restart login failed")

    new_token = body["access_token"]

    status, body = request(
        "GET", "/auth/me", token=new_token
    )

    check("New session active", status == 200)

    status, body = request(
        "POST", "/auth/logout", token=new_token
    )

    check("New session logout", status == 200)

    status, body = request(
        "GET", "/auth/me", token=new_token
    )

    check("New session revoked", status == 401)

    print("\n========== REGRESSION SUMMARY ==========")
    print("Total :", passed + failed)
    print("Passed:", passed)
    print("Failed:", failed)

    if failed:
        raise SystemExit(1)


if __name__ == "__main__":
    main()