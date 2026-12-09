
import json
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

url = (
    "https://attack-taxii.mitre.org/api/v21/collections/"
    "x-mitre-collection--1f5f1533-f617-4ca8-9ab4-6a02367fa019/"
    "objects/attack-pattern--ad255bfe-a9e6-4b52-a258-8d3462abe842/"
)

istek = Request(
    url,
    headers={"Accept": "application/taxii+json;version=2.1"}
)

try:
    with urlopen(istek, timeout=30) as yanit:
        veri = json.load(yanit)

    nesneler = veri.get("objects", [])

    print("Gelen STIX nesnesi sayisi:", len(nesneler))

    for nesne in nesneler:
        print("Tur:", nesne.get("type"))
        print("ID:", nesne.get("id"))
        print("Ad:", nesne.get("name"))
        print("STIX surumu:", nesne.get("spec_version"))
        print("Son degisiklik:", nesne.get("modified"))

    if nesneler:
        with open("mitre_data_obfuscation.json", "w", encoding="utf-8") as dosya:
            json.dump(nesneler[0], dosya, ensure_ascii=False, indent=4)

        print("\nSTIX nesnesi JSON dosyasina kaydedildi!")


except HTTPError as hata:
    print("HTTP hatasi:", hata.code)
except URLError as hata:
    print("Baglanti hatasi:", hata)
except json.JSONDecodeError:
    print("Sunucudan gecerli JSON gelmedi.")
