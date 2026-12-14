# SyslogRadar

[English](README.md) | **Türkçe**

Python ve tcpdump kullanan, üreticiden bağımsız Linux syslog ağ trafiği keşif ve paket metadata analiz aracı.

## Mimari

```mermaid
flowchart LR
 A["UDP / TCP trafik"] --> B["tcpdump / BPF"] --> C["IPv4 / IPv6 özetleri"] --> D["IP / PPS / Durum"] --> E["Terminal / İsteğe bağlı rapor"]
```

## Gereksinimler ve kullanım

Linux, Python 3, tcpdump ve yetkili paket yakalama izinleri gerekir. Harici Python paketi gerekmez.

```bash
git clone https://github.com/atilladuran/syslogradar.git
cd syslogradar
sudo python3 syslogradar.py --duration 60
sudo python3 syslogradar.py --interface eth0 --port 514 --duration 30 --max-packets 10000
sudo python3 syslogradar.py --duration 60 --output-dir /tmp
python3 syslogradar.py --help
```

Varsayılan arayüz any, hedef port 514. Araç ham PCAP yerine tcpdump metinsel paket özetlerini işler. IPv4 ve IPv6 desteklenir. Tanınmayan özetler ve kaynak sınırını aşan paketler ayrı sayılır. Ekranda en fazla 50 kaynak gösterilir; raporda tutulan tüm kaynaklar bulunur.

## Güvenli çalışma

| Özellik | Varsayılan |
|---|---|
| Süre | 60 saniye (1–600) |
| Paket sınırı | 50.000 (en fazla 1.000.000) |
| Kaynak sınırı | 2.000 (en fazla 10.000) |
| Ekran yenileme | 10 saniye (5–60) |
| CPU | Nice değeri 19 artırılır |
| Sanal adres alanı | 256 MiB |
| tcpdump tampon isteği | 1024 KiB |
| Rapor | Kapalı |

Kullanıcı bazlı çalışma kilidi bulunur. Kalıcı uygulama logu oluşturulmaz. İsteğe bağlı raporlar kullanıcı ve hedef başına 10 girdi ile sınırlıdır. Eski raporları manuel taşıyın; otomatik silme yoktur. Ctrl+C ve SIGTERM yakalamayı sonlandırmayı dener; gerektiğinde tcpdump zorla durdurulur. İptal kodu 130'dur.

## Sınırlamalar

Paket sınırı saniyelik trafik hızını sınırlamaz. Yoğun trafikte CPU yükü ve kernel paket kayıpları oluşabilir. Belirli arayüz ve kısa süre tercih edin. Son görülme zamanı işleme zamanıdır. Ortalama PPS, tutulan tanınmış paketlerin geçen süreye oranıdır. TCP ACK ve yeniden iletimler sayılabilir; paket sayısı log sayısı değildir. Fragmentasyon, özet biçimi ve yakalama yönü desteği doğruluğu etkileyebilir.

Payload örneği veya PCAP dışa aktarılmaz; tcpdump sınırlı uzunlukta paket baytlarını dahili olarak yakalar. Raporlarda kaynak IP adresleri bulunur. Yalnızca yetkili ağlarda kullanın. Servis ve firewall kuralları değiştirilmez.

## Testler

```bash
python3 -m py_compile syslogradar.py
python3 -m unittest discover -s tests -v
```

## Durum

Sürüm 1.1.0. Canlı ortam doğrulaması bekleniyor. Lisans seçilmedi.

![Sentetik terminal ön izlemesi](docs/terminal-preview.svg)

Görsel gerçek çalıştırma kaydı değildir.

## İlgili projeler

- [SyslogPulse](https://github.com/atilladuran/syslogpulse)
- [ArchiveLens](https://github.com/atilladuran/archivelens)
