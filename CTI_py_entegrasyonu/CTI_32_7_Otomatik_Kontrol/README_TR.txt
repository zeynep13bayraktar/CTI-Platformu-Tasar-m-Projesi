CTI 32.7 - TEKRARLANAN TAXII KONTROLU (STAGING)

CTI_py_entegrasyonu klasorune cikarin. Normal PowerShell/VS Code terminalinden:
.\.venv\Scripts\python.exe .\CTI_32_7_Otomatik_Kontrol\cti_32_7_monitor.py

Program parola istemez, PostgreSQL'e baglanmaz, kaynak acmaz. 32.6 raporu ve
SQLite kanitini salt okunur dogrular. Ortak MITRE rate-limit durumunu ve kilidini
kullanir. Her calismada en fazla uc yeni sayfa (retry haric) isler. Yarım tarama
devam eder, tamamlanan taramadan sonra yeni bir SQLite penceresi baslar.
Baslangic 2026-11-04T00:00:00Z sabit kalir; uygulanan watermark yoktur.
Tum sayfalar, nesneler ve dogrulama sonuclari yerel SQLite dosyalarinda kalir.
Tekrarlanan nesneler farkli pencerelerde yeniden indirilebilir. Disk kullanimi
zamanla artabilir; otomatik silme yoktur. Bu kapsam tarihsel eksiksizlik kaniti
degildir. Durum staging_review_required ise PostgreSQL'e yazmadan inceleyin.

Son rapor:
.\.venv\Scripts\python.exe .\CTI_32_7_Otomatik_Kontrol\cti_32_7_monitor.py --status

Token gecersizlesirse, once hata sebebini inceleyin. --restart-window ancak
bilincli olarak kullanilir; eski SQLite kaniti silinmez, ayni sabit tarihten
tekrar baslanir. Bozuk eski SQLite dosyalari otomatik atlanmaz.

ZAMANLAYICI (ilk elle calistirma basarili olduktan sonra)
Normal PowerShell'de proje kokunde, kayit komutlarini kullanin:
$ErrorActionPreference = 'Stop'
$root = (Get-Location).Path
$py = Join-Path $root '.venv\Scripts\python.exe'
$script = Join-Path $root 'CTI_32_7_Otomatik_Kontrol\cti_32_7_monitor.py'
if (!(Test-Path $py) -or !(Test-Path $script)) { throw 'Proje klasorunu kontrol edin.' }
$task = 'CTI-MITRE-Staging'
if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) { throw 'Gorev zaten var. Uzerine yazilmadi.' }
$action = New-ScheduledTaskAction -Execute $py -Argument ('"{0}"' -f $script) -WorkingDirectory $root
$trigger = New-ScheduledTaskTrigger -Daily -At '12:00'
$principal = New-ScheduledTaskPrincipal -UserId ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name) -LogonType Interactive -RunLevel Limited
$settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 2)
Register-ScheduledTask -TaskName $task -Action $action -Trigger $trigger -Principal $principal -Settings $settings
Get-ScheduledTaskInfo -TaskName $task

Gorev sadece kullanici oturumu acikken calisabilir; bilgisayari uyandirmak veya
acmak icin ayarlanmamistir. Varsayilan pil ayarlari gecerlidir. 12:00 yerel saat
ornektir ve degistirilebilir. Gorevi silmeden duraklatmak:
Disable-ScheduledTask -TaskName 'CTI-MITRE-Staging'

LIMIT: Yerel staging otomasyonu; yeni surum uygulama, kalici applied cursor,
uretim secret store, OS service identity, publication yok. Windows scheduler
ve gercek HTTP testi hedef bilgisayarda yapilacak. Sentetik testlerde gercek
STIX validator yerine kontrollu sahte validator kullanilmistir.
