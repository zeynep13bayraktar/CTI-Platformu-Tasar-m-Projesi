// Navigasyon kaydı: yeni ekran eklemek için tek kaynak.
// preview: mevcut örnek ekran; planned: henüz geliştirilmedi; deferred: ikinci dönem.
const item = (id, label, description, stage, status = "planned") => ({ id, label, description, stage, status });
export const navigation = [
  { id: "workspace", label: "Çalışma alanı", items: [
    item("dashboard", "Genel Bakış", "İstihbarat göstergeleri ve aktivite özeti", 3, "preview"),
    item("search", "Gelişmiş Arama", "Sayfa, örnek yönetim kaydı ve STIX nesnesi arama", 4, "preview"),
  ] },
  { id: "intelligence", label: "İstihbarat", items: [
    item("reports", "Analizler ve Raporlar", "İstihbarat raporları ve ilişkili nesneler", 7, "preview"),
    item("observations", "Gözlemler (IoC)", "Göstergeler, gözlemlenebilir teknik veriler ve STIX alanları", 6, "preview"),
    item("incidents", "Olaylar", "Olay kayıtları ve bağlamları", 7, "preview"),
    item("actors", "Tehdit Aktörleri", "Aktör profilleri ve ilişkileri", 5, "preview"),
    item("campaigns", "Kampanyalar ve Gruplar", "Kampanya ve intrusion-set nesneleri", 5, "preview"),
    item("malware", "Zararlı Yazılımlar ve Araçlar", "Malware ve tool nesneleri", 6, "preview"),
    item("vulnerabilities", "Zafiyetler", "CVE kayıtları ve mevcut CVSS bilgileri", 6, "preview"),
    item("mitre", "MITRE ATT&CK", "Ortak katalogdan taktik ve teknik matrisi", 8, "preview"),
    item("entities", "Varlıklar ve Konumlar", "Kimlikler, sektörler ve coğrafi bağlam", 7, "preview"),
    item("graph", "İlişki Ağı", "Merkez nesne, keşif derinliği ve bağlantı türüne göre ilişki ağı", 8, "preview"),
  ] },
  { id: "data", label: "Veri yönetimi", items: [
    item("stix", "STIX Nesneleri", "STIX nesneleri ve sürümleri", 4, "preview"),
    item("sources", "Veri Kaynakları", "İstihbarat kaynakları ve yapılandırmaları", 9, "preview"),
    item("collection", "Veri Toplama ve Aktarım", "Toplama süreçleri ve çalışma geçmişi", 9, "preview"),
    item("validation", "Doğrulama ve İçe Aktarma", "Doğrulama ve içe aktarma kuyrukları", 9, "preview"),
    item("conflicts", "Çakışmalar ve Hatalar", "Çakışma kayıtları ve işleme hataları", 9, "preview"),
  ] },
  { id: "sharing", label: "Veri paylaşımı", items: [
    item("taxii", "TAXII Koleksiyonları", "Koleksiyonlar, üyelikler ve uzak sunucular", 10, "preview"),
    item("sharing-policies", "Paylaşım Politikaları", "Nesne politikaları, kuruluş izinleri ve marking kuralları", 10, "preview"),
    item("approvals", "Yayın Onayları", "Dış yayın kararları ve inceleme kayıtları", 10, "preview"),
  ] },
  { id: "admin", label: "Yönetim ve güvenlik", items: [
    item("users", "Kullanıcılar", "Kullanıcı hesapları", 11, "preview"),
    item("organizations", "Organizasyonlar", "Organizasyonlar ve üyelikler", 11, "preview"),
    item("groups", "Kullanıcı Grupları", "IAM grup üyelikleri", 11, "preview"),
    item("roles", "Roller ve İzinler", "Rol ve izin yönetimi", 11, "preview"),
    item("markings", "Marking ve Erişim Politikaları", "Veri sınıflandırma ve erişim kuralları", 11, "preview"),
    item("audit", "Denetim Kayıtları", "İşlem ve erişim geçmişi", 12, "preview"),
    item("health", "Sistem Sağlığı", "Servis olayları, işleme durumu ve bağlantı bilgileri", 12, "preview"),
    item("settings", "Ayarlar ve Profil", "Kullanıcı profili ve yerel arayüz tercihleri", 13, "preview"),
  ] },
  { id: "future", label: "Gelecek geliştirmeler", items: [
    item("ai", "AI Asistanı", "İkinci dönem geliştirme kapsamı", null, "deferred"),
  ] },
];
export const pageById = Object.fromEntries(navigation.flatMap(group => group.items.map(page => [page.id, { ...page, group: group.label }])));
