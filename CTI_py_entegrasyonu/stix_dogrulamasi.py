
from stix2validator import (
    validate_file,
    ValidationOptions,
    print_results
)

dosya = "mitre_data_obfuscation.json"

ayarlar = ValidationOptions(version="2.1")

sonuc = validate_file(dosya, ayarlar)

print("STIX 2.1 dogrulama sonucu:")
print("Gecerli mi?", sonuc.is_valid)

print_results(sonuc)
