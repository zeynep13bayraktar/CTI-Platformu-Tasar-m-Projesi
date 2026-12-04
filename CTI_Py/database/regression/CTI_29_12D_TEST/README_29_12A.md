# 29.12A – Son sema regresyonu

Kaynak 5432 salt okunur; gecici 55432 cluster. Onceki 23 SQL dosyasi degismedi (21 kalici test migration, iki gecici offline prosedur). 12 migration + ayri fixture setleri + 9 migration tek adayda. Her test kendi sentetik kurumlarinda calisir. 10F 51, 10H 34, 11A 42, 11B 29, 11C 35, 11D 37: toplam hedef 228. Eski 10G migration-oncesi legacy kontrolleri burada tekrar edilmez; 10F kismi ayni beklentilerle calisir. Eski testlerde migration adimlari tekrar edilmez. Yeni SQL yok. Daha eski RPC ve eszamanlilik paketlerinin son semada tam regresyonu henuz yapilmadi; eski onaysiz admin fixture'lari artik gecerli degil. Gercek kimlik, TLS, vault, restore, canli kurulum kabul edilmedi. Test dosyalarini canliya uygulamayin.

PowerShell: .\.venv\Scripts\python.exe .\CTI_29_12A_TEST\cti_v2_29_12a_test.py
