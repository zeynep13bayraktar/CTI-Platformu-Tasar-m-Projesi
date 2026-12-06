export const kpiStats = [
  { id: 1, title: "Toplam Varlık (Son 24s)", value: "1,482", change: "+14.2%", level: "info" },
  { id: 2, title: "STIX İlişki Sayısı", value: "3,915", change: "+8.7%", level: "success" },
  { id: 3, title: "Kritik / Olağandışı Tehdit", value: "64", change: "+21.5%", level: "critical" },
  { id: 4, title: "Aktif İstihbarat Beslemesi", value: "12 / 12", change: "TAXII Senkron", level: "normal" }
];

export const activityTrend = [
  { gun: "Pzt", ioc: 140, kritik: 12 },
  { gun: "Sal", ioc: 195, kritik: 18 },
  { gun: "Çar", ioc: 170, kritik: 15 },
  { gun: "Per", ioc: 260, kritik: 29 },
  { gun: "Cum", ioc: 310, kritik: 34 },
  { gun: "Cmt", ioc: 245, kritik: 22 },
  { gun: "Paz", ioc: 290, kritik: 31 }
];

export const targetSectors = [
  { sektor: "Finans & Bankacılık", oran: 38 },
  { sektor: "Kamu & Savunma", oran: 27 },
  { sektor: "Enerji Altyapısı", oran: 19 },
  { sektor: "Telekomünikasyon", oran: 16 }
];

export const stixIndicators = [
  {
    id: "indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f",
    type: "IPv4",
    value: "185.220.101.42",
    threatActor: "APT29 (Cozy Bear)",
    cve: "CVE-2024-3400",
    score: 94,
    source: "Unit 42 Feed",
    timestamp: "2026-12-04 16:45",
    pattern: "[ipv4-addr:value = '185.220.101.42']",
    description: "Komuta ve Kontrol (C2) sunucusu olarak işaretlenen şüpheli çıkış düğümü."
  },
  {
    id: "indicator--4a9c1f10-33b2-4e8a-b122-77d91e20a411",
    type: "Domain",
    value: "update-security-kernel[.]net",
    threatActor: "Lazarus Group",
    cve: "CVE-2024-21413",
    score: 89,
    source: "MISP / PhishTank",
    timestamp: "2026-12-04 15:20",
    pattern: "[domain-name:value = 'update-security-kernel.net']",
    description: "Kimlik avı (Phishing) kampanyasında zararlı yük dağıtımı için kullanılan alan adı."
  },
  {
    id: "indicator--9f12b7c4-8811-4d3a-9c55-1029384756ab",
    type: "File Hash",
    value: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    threatActor: "LockBit 3.0",
    cve: "CVE-2023-4966",
    score: 97,
    source: "Kaspersky TI",
    timestamp: "2026-12-04 14:10",
    pattern: "[file:hashes.'SHA-256' = 'e3b0c44298fc1c149afbf4c8996fb924...']",
    description: "Fidye yazılımı şifreleme modülüne ait SHA-256 dijital parmak izi."
  },
  {
    id: "indicator--2c7d8e9f-5544-4b22-a111-665544332211",
    type: "URL",
    value: "hxxp://login-verify-auth[.]com/session/token.php",
    threatActor: "FIN7",
    cve: "CVE-2024-3094",
    score: 76,
    source: "PhishTank API",
    timestamp: "2026-12-04 12:30",
    pattern: "[url:value = 'http://login-verify-auth.com/session/token.php']",
    description: "Kurumsal oturum çerezlerini hedefleyen sahte kimlik doğrulama bağlantısı."
  },
  {
    id: "indicator--7b3a1d9e-9988-4c77-b666-554433221100",
    type: "CVE",
    value: "CVE-2024-3400",
    threatActor: "APT29 (Cozy Bear)",
    cve: "CVSS 10.0",
    score: 98,
    source: "MITRE ATT&CK / NVD",
    timestamp: "2026-12-04 11:05",
    pattern: "[vulnerability:name = 'CVE-2024-3400']",
    description: "Ağ geçidi cihazlarında kimlik doğrulamasız uzaktan kod yürütme (RCE) zafiyeti."
  }
];

export const mitreMatrix = [
  {
    tactic: "Initial Access",
    techniques: [
      { code: "T1566", name: "Phishing", hits: 42, level: "high" },
      { code: "T1190", name: "Exploit Public App", hits: 31, level: "high" },
      { code: "T1078", name: "Valid Accounts", hits: 14, level: "medium" }
    ]
  },
  {
    tactic: "Execution",
    techniques: [
      { code: "T1059", name: "Command & Scripting", hits: 37, level: "high" },
      { code: "T1204", name: "User Execution", hits: 19, level: "medium" },
      { code: "T1047", name: "WMI", hits: 6, level: "low" }
    ]
  },
  {
    tactic: "Persistence",
    techniques: [
      { code: "T1547", name: "Boot Autostart", hits: 22, level: "medium" },
      { code: "T1053", name: "Scheduled Task", hits: 28, level: "high" },
      { code: "T1136", name: "Create Account", hits: 8, level: "low" }
    ]
  },
  {
    tactic: "Exfiltration",
    techniques: [
      { code: "T1041", name: "Exfil Over C2", hits: 33, level: "high" },
      { code: "T1567", name: "Exfil Over Web", hits: 15, level: "medium" },
      { code: "T1048", name: "Alternative Protocol", hits: 5, level: "low" }
    ]
  }
];

export const graphNodes = [
  { id: "apt29", label: "APT29 (Cozy Bear)", type: "Threat Actor", x: 140, y: 150, color: "#f43f5e", detail: "Devlet destekli gelişmiş kalıcı tehdit (APT) grubu." },
  { id: "ip1", label: "185.220.101.42", type: "IPv4", x: 380, y: 70, color: "#06b6d4", detail: "Aktif Komuta Kontrol (C2) sunucusu — Risk Skoru: 94/100" },
  { id: "cve1", label: "CVE-2024-3400", type: "Vulnerability", x: 380, y: 230, color: "#f59e0b", detail: "Kritik RCE Zafiyeti (CVSS 10.0) — Sömürü tespit edildi." },
  { id: "mal1", label: "Cobalt Strike Beacon", type: "Malware", x: 620, y: 150, color: "#a855f7", detail: "Bellek içi çalışan sızma sonrası zararlı yük." }
];

export const graphEdges = [
  { from: "apt29", to: "ip1", label: "uses" },
  { from: "apt29", to: "cve1", label: "exploits" },
  { from: "ip1", to: "mal1", label: "delivers" },
  { from: "cve1", to: "mal1", label: "drops" }
];
