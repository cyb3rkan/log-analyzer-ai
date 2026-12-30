# 🛡️ Log Analyzer AI

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-In_Development-yellow?style=for-the-badge)

Güvenlik loglarını analiz eden, saldırı girişimlerini tespit eden ve raporlayan komut satırı aracı. Tespit kural tabanlıdır; isteğe bağlı olarak OpenAI ile yorumlama ve Isolation Forest ile anomali tespiti eklenebilir.

## ✨ Özellikler

- **Log formatları:** Nginx, Apache, Syslog, Windows Event Log
- **URL decode:** `%27+UNION+SELECT` gibi encode edilmiş saldırıları da yakalar
- **Canlı izleme:** `tail -f` tarzı takip
- **AI analizi (opsiyonel):** OpenAI ile sınıflandırma ve SOC tarzı korelasyon
- **ML anomali tespiti (opsiyonel):** kendi temiz trafiğinizle eğitilen Isolation Forest
- **Web dashboard:** Flask + Chart.js
- **Raporlama:** JSON ve TXT
- **Otomatik yanıt:** Slack bildirimi ve IP engelleme kararı (**DRY-RUN**: engellenecek IP yalnızca loglanır, sisteme kural yazılmaz)

## 🔍 Tespit yetenekleri

| Tehdit türü | Yöntem |
|---|---|
| Brute force | Kayan pencere + eşik (varsayılan: 60 sn'de 5 başarısız deneme) |
| SQL injection | URL decode + regex, opsiyonel AI sınıflandırma |
| Path traversal | Desen eşleştirme |
| XSS | Payload analizi |
| Şüpheli User-Agent | Bilinen tarama araçları (sqlmap, nikto, masscan, wpscan …) |
| Anomali | Isolation Forest (eğitilmiş model gerekir) |

> Tespit oranları etiketli bir veri setiyle henüz ölçülmedi, bu yüzden doğruluk yüzdesi verilmiyor.

## 📦 Kurulum

Python 3.11 veya üzeri gerekir.

```bash
git clone https://github.com/cyb3rkan/log-analyzer-ai.git
cd log-analyzer-ai

python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

pip install -r requirements.txt

cp config.example.yaml config.yaml
cp .env.example .env            # API key'leri yalnızca AI ve Slack için gerekir
```

## 🚀 Kullanım

| Komut | Açıklama |
|---|---|
| `analyze` | Dosya veya dizin analizi |
| `watch` | Canlı log izleme |
| `dashboard` | Web arayüzü |
| `ai-analyze` | AI ile analiz (OpenAI key gerekir) |
| `soc-analyze` | AI ile korelasyon ve kampanya tespiti (OpenAI key gerekir) |
| `test-ai` | AI bağlantı testi |
| `train` | Anomali modelini eğitme |

```bash
# Tek dosya
python log_analyzer.py analyze --file /var/log/nginx/access.log

# Apache formatı
python log_analyzer.py analyze --file access.log --format apache

# Dizin
python log_analyzer.py analyze --directory /var/log/nginx --pattern "*.log"

# Canlı izleme
python log_analyzer.py watch --file /var/log/nginx/access.log

# Dashboard (yalnızca 127.0.0.1'de açılır)
python log_analyzer.py dashboard --port 8080 --file access.log

# AI analizi
python log_analyzer.py ai-analyze --file access.log --lines 30
python log_analyzer.py soc-analyze --file access.log --lines 100
```

> Dashboard'da kimlik doğrulama yoktur. `--host 0.0.0.0` seçeneğini yalnızca güvendiğiniz bir ağda kullanın.
>
> `ai-analyze` ve `soc-analyze` log satırlarını OpenAI'a gönderir. Kişisel veri içeren loglarda bunu göz önünde bulundurun.

### Örnek çıktı

```
     Analysis Summary
┌─────────────────────┬───┐
│ Lines Processed     │ 2 │
│ Threats Detected    │ 2 │
│ Unique Attacker IPs │ 1 │
│   CRITICAL          │ 1 │
│   MEDIUM            │ 1 │
└─────────────────────┴───┘
```

## ⚙️ Konfigürasyon

Tüm ayarlar [`config.example.yaml`](config.example.yaml) dosyasında, açıklamaları [docs/CONFIG.md](docs/CONFIG.md) içindedir. En sık değiştirilenler:

```yaml
detection:
  brute_force:
    threshold: 5
    window: 60          # saniye

whitelist:              # buradaki IP'ler hiçbir zaman tehdit sayılmaz
  ips:
    - 127.0.0.1
```

## 📁 Proje yapısı

```
log-analyzer-ai/
├── log_analyzer.py        # CLI giriş noktası
├── live_log_generator.py  # Deneme için örnek log üretici
├── config.example.yaml
├── src/
│   ├── analyzer.py        # Analiz motoru
│   ├── detector.py        # Kural tabanlı tespit
│   ├── reporter.py        # JSON/TXT rapor
│   ├── responder.py       # Slack bildirimi, engelleme kararı (dry-run)
│   └── parsers/           # nginx, apache, syslog, windows
├── models/
│   ├── classifier.py      # OpenAI sınıflandırıcı
│   └── anomaly_detector.py
├── dashboard/             # Flask arayüzü
├── tests/
└── docs/
```

## 🧪 Test

```bash
pytest tests/ -v
```

## 📄 Dokümantasyon

[Kurulum](docs/INSTALL.md) · [Konfigürasyon](docs/CONFIG.md) · [AI kullanımı](docs/AI_GUIDE.md) · [Dedektörler](docs/DETECTORS.md) · [Dashboard](docs/DASHBOARD.md) · [Sorun giderme](docs/TROUBLESHOOT.md)

## 🛣️ Yol haritası

- [ ] Gerçek iptables/firewall entegrasyonu
- [ ] Telegram bildirimi
- [ ] Etiketli veri setiyle tespit oranı ölçümü
- [ ] Docker imajı

## ⚠️ Sorumluluk reddi

Bu araç yalnızca yetkili olduğunuz sistemlerde ve yasal amaçlarla kullanılmalıdır.

## 📜 Lisans

[MIT](LICENSE) · [LinkedIn](https://www.linkedin.com/in/erkansahin23/)
