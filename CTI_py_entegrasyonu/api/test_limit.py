import getpass
import json
from urllib.request import Request, urlopen
from urllib.error import HTTPError

base = "http://127.0.0.1:8001/api/v1"

password = getpass.getpass("Uygulama parolasi: ")

login = Request(
    base + "/auth/login",
    data=json.dumps({
        "email": "demo@example.invalid",
        "password": password
    }).encode(),
    headers={"Content-Type": "application/json"},
    method="POST"
)

with urlopen(login) as response:
    token = json.loads(response.read())["access_token"]

req = Request(
    base + "/stix/search?limit=101",
    headers={"Authorization": f"Bearer {token}"}
)

try:
    with urlopen(req) as response:
        print("HTTP:", response.status)
except HTTPError as exc:
    print("HTTP:", exc.code)
    print(exc.read().decode())