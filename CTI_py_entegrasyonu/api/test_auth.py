import getpass
import json
from urllib.request import Request, urlopen
from urllib.error import HTTPError

BASE_URL = "http://127.0.0.1:8001/api/v1/auth"


def request(method, path, data=None, token=None):
    headers = {"Content-Type": "application/json"}

    if token:
        headers["Authorization"] = f"Bearer {token}"

    req = Request(
        BASE_URL + path,
        data=json.dumps(data).encode() if data is not None else None,
        headers=headers,
        method=method
    )

    try:
        with urlopen(req, timeout=20) as response:
            return response.status, json.loads(response.read())

    except HTTPError as exc:
        return exc.code, {}


password = getpass.getpass("Uygulama parolasi: ")

status, body = request("POST", "/login", {
    "email": "demo@example.invalid",
    "password": password
})

print("1. Login:", status)

if status != 200:
    raise SystemExit("Giris basarisiz. Test durduruldu.")

token = body["access_token"]

status, body = request("GET", "/me", token=token)
print("2. Me:", status)

status, body = request("POST", "/logout", token=token)
print("3. Logout:", status)

status, body = request("GET", "/me", token=token)
print("4. Me after logout:", status)