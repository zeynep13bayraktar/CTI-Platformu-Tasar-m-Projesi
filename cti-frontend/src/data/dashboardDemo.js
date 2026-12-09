// Tamamen sentetik, deterministik önizleme verileri. API veya gerçek sistem ölçümü değildir.
export const objectTypes = [
  { type: 'indicator', label: 'Göstergeler', color: '#22d3ee' },
  { type: 'attack-pattern', label: 'Saldırı teknikleri', color: '#818cf8' },
  { type: 'vulnerability', label: 'Zafiyetler', color: '#fbbf24' },
  { type: 'malware', label: 'Zararlı yazılımlar', color: '#fb7185' },
  { type: 'relationship', label: 'İlişkiler', color: '#34d399' },
  { type: 'other', label: 'Diğer nesneler', color: '#94a3b8' },
];
export const periodOptions = [7, 14, 30];
const end = Date.UTC(2026, 11, 8); // Sabit senaryo tarihi; gerçek saat değil.
const dateAt = offset => new Date(end + offset * 86400000).toISOString().slice(0, 10);
export const demoEndDate = dateAt(0);
export const demoDays = Array.from({ length: 30 }, (_, i) => {
  const counts = [14 + (i * 7 % 23), 8 + (i * 11 % 19), 4 + (i * 3 % 13), 3 + (i * 5 % 9), 18 + (i * 13 % 29), 7 + (i * 2 % 11)];
  const imported = counts.reduce((a, b) => a + b, 0);
  const duplicate = 5 + i % 11, rejected = 1 + i % 4, conflict = i % 3, failed = i % 2;
  const queued = 2 + i % 7, validated = i % 5;
  return { date: dateAt(i - 29), counts, imported, duplicate, rejected, conflict, failed, queued, validated,
    received: imported + duplicate + rejected + conflict + failed + queued + validated };
});
// Her satırın durumu, seçili dönemde alınmış adayın senaryo sonundaki durumudur.
export function summarizeDashboard(days) {
  if (!periodOptions.includes(days)) throw new RangeError('Desteklenmeyen dönem');
  const activity = demoDays.slice(-days);
  const sum = key => activity.reduce((total, row) => total + row[key], 0);
  const distribution = objectTypes.map((item, index) => ({ ...item, count: activity.reduce((n, row) => n + row.counts[index], 0) }));
  const states = [
    ['imported', 'İçe aktarıldı', '#34d399'], ['duplicate', 'Tekrar kayıt', '#94a3b8'],
    ['queued', 'Kuyrukta', '#38bdf8'], ['validated', 'Doğrulandı / bekliyor', '#818cf8'],
    ['rejected', 'Reddedildi', '#fbbf24'], ['conflict', 'Çakışma', '#fb923c'], ['failed', 'Başarısız', '#fb7185'],
  ].map(([key, label, color]) => ({ key, label, color, count: sum(key) }));
  return { activity, distribution, states, received: sum('received'), imported: sum('imported'), relationships: distribution.find(x => x.type === 'relationship').count, pending: sum('queued') + sum('validated'), start: activity[0].date, end: demoEndDate };
}
// Kaynaklar gerçek kurumlardan bağımsız, sentetik örneklerdir. enabled ve runStatus farklı kavramlardır.
export const demoSources = [
  { id: 'demo-source-1', name: 'Demo ATT&CK paketi', type: 'bundle', enabled: true, runStatus: 'completed', time: '08.12.2026 09:20' },
  { id: 'demo-source-2', name: 'Demo CVE beslemesi', type: 'api', enabled: true, runStatus: 'partial', time: '08.12.2026 10:40' },
  { id: 'demo-source-3', name: 'Demo TAXII koleksiyonu', type: 'taxii', enabled: true, runStatus: 'running', time: '08.12.2026 11:00' },
  { id: 'demo-source-4', name: 'Demo OSINT akışı', type: 'rss', enabled: true, runStatus: 'failed', time: '08.12.2026 08:50' },
  { id: 'demo-source-5', name: 'Demo arşiv kaynağı', type: 'bundle', enabled: false, runStatus: null, time: null },
];
export const demoRecent = [
  { id: 'demo-01', name: 'Örnek alan adı göstergesi', type: 'indicator', source: 'Demo OSINT akışı', time: '08.12.2026 10:55' },
  { id: 'demo-02', name: 'Örnek saldırı tekniği', type: 'attack-pattern', source: 'Demo ATT&CK paketi', time: '08.12.2026 10:32' },
  { id: 'demo-03', name: 'Örnek zafiyet kaydı', type: 'vulnerability', source: 'Demo CVE beslemesi', time: '08.12.2026 10:20' },
  { id: 'demo-04', name: 'Örnek zararlı yazılım profili', type: 'malware', source: 'Demo TAXII koleksiyonu', time: '08.12.2026 09:45' },
  { id: 'demo-05', name: 'Örnek nesne ilişkisi', type: 'relationship', source: 'Demo ATT&CK paketi', time: '08.12.2026 09:15' },
];
