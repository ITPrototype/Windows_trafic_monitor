# tmon — jonli trafik monitori

Windows uchun yengil CLI. Kompyuterga kiruvchi/chiquvchi trafikni real vaqtda
ko'rsatadi: **qaysi jarayon → qaysi domen → qaysi davlat → qaysi provayder**,
va har bir ulanish uchun tezlik.

Windows Resource Monitor'da domen va joylashuv yo'q, Wireshark esa og'ir va
paketlarni jarayonga bog'lamaydi. tmon shu bo'shliqni to'ldiradi.

```
┌─ trafik monitor ──────────────────────────────────────────────────────────┐
│  ▼      1.2MB/s  (jami 340.5MB)      ▲     45.3KB/s  (jami 12.1MB)        │
│  oqimlar: 23   paketlar: 84120   interfeys: 6   geoip: ip-api.com         │
└───────────────────────────────────────────────────────────────────────────┘
 JARAYON      PID   P    PORT      ▼        ▲    MASOFAVIY IP   DOMEN         JOY          PROVAYDER
 brave.exe   9204  TCP  53135  1.1MB/s   12KB/s  142.250.185.78 youtube.com   US Mountain  Google LLC
 claude.exe  4412  TCP  51175   33B/s    55B/s   160.79.104.10  api.anthropic US San Fran  Anthropic
```

## Nega tez va aniq

- **Haqiqiy paketlar** — Npcap orqali o'qiladi, taxmin emas. Har bayt sanaladi.
- **DNS javoblarini ushlaydi** — brauzer qaysi domenni so'raganini ko'radi.
  Shuning uchun `googlevideo.com` emas, `youtube.com` ko'rsatiladi. PTR faqat
  zaxira sifatida ishlatiladi.
- **Hech narsa UI'ni bloklamaydi** — DNS, GeoIP va jarayon so'rovlari alohida
  thread'larda, keshlanadi. Jadval har soniyada muzlamasdan yangilanadi.

## O'rnatish

Npcap kerak (Wireshark bilan birga keladi) — [npcap.com](https://npcap.com).

```powershell
pip install -r requirements.txt
```

## Ishga tushirish

```powershell
.\run.ps1                     # administrator huquqi bilan (tavsiya etiladi)
python -m tmon                # yoki to'g'ridan-to'g'ri
```

Administrator huquqisiz ham ishlashi mumkin, lekin boshqa foydalanuvchilarning
jarayon nomlari `?` bo'lib qoladi.

## Bayroqlar

| Bayroq | Vazifasi |
|---|---|
| `-i, --iface NAME` | Faqat shu interfeys (bir necha marta berish mumkin) |
| `--list-ifaces` | Interfeyslar ro'yxati |
| `-n, --interval SEC` | Yangilanish oralig'i (default: 1.0) |
| `-t, --top N` | Qatorlar soni (default: ekran balandligi) |
| `-s, --sort rate\|total\|recent` | Saralash mezoni |
| `-f, --filter BPF` | Paket filtri, masalan `'tcp port 443'` |
| `-d, --duration SEC` | N sekund kuzatib, hisobot chiqarish |
| `--idle SEC` | Jim oqimni jadvaldan o'chirish vaqti (default: 90) |
| `--geo auto\|offline\|online\|off` | GeoIP manbasi |
| `--mmdb PATH` | MaxMind bazasi yo'li |
| `--no-dns` | Teskari DNS (PTR) so'rovlarini o'chirish |
| `--read-only` | Uzish/bloklash tugmalarini butunlay o'chirish |

Misollar:

```powershell
python -m tmon -f "tcp port 443"        # faqat HTTPS
python -m tmon -s total -n 2            # jami hajm bo'yicha, 2 sekundda
python -m tmon -d 60 --geo off          # 1 daqiqa, tashqi so'rovsiz
```

## Boshqaruv tugmalari

| Tugma | Amal |
|---|---|
| `↑` `↓` / `k` `j` | Qator tanlash |
| `x` | Tanlangan **ulanishni uzish** (jarayonga tegmasdan) |
| `K` | Tanlangan **jarayonni to'xtatish** |
| `b` | Masofaviy IP'ni **bloklash** (firewall) |
| `u` | **Blokdan chiqarish** |
| `l` | Bloklanganlar ro'yxati |
| `s` | Saralashni almashtirish |
| `p` | Pauza |
| `q` | Chiqish |

Uzish, to'xtatish va bloklash **tasdiq so'raydi** (`h` = ha, `n` = yo'q).
Blokdan chiqarish tasdiqsiz bajariladi — u holatni tiklaydi, buzmaydi.

Bloklangan IP'lar jadvalda ⛔ belgisi bilan ko'rinadi.

## Bloklash — terminaldan

Monitorni ochmasdan ham boshqarish mumkin:

```powershell
python -m tmon block 203.0.113.5      # bloklash
python -m tmon unblock 203.0.113.5    # blokdan chiqarish
python -m tmon blocklist              # ro'yxat
```

### Uch amal orasidagi farq

| Amal | Nima qiladi | Qancha davom etadi |
|---|---|---|
| `x` ulanishni uzish | Bitta TCP ulanishga RST yuboradi (`SetTcpEntry`) | Vaqtinchalik — dastur qayta ulanishi mumkin |
| `K` jarayonni to'xtatish | Butun jarayonni yopadi | Dastur qayta ishga tushgunicha |
| `b` bloklash | Windows Firewall qoidasi yaratadi | **Doimiy** — qayta yuklashdan keyin ham qoladi |

Bloklash Windows Firewall'da `tmon-block-<IP>` nomli qoida yaratadi (kiruvchi va
chiquvchi uchun). U tmon yopilgandan keyin ham saqlanib qoladi — bu ataylab
shunday. Qoidalarni `python -m tmon blocklist` bilan ko'rish, `unblock` bilan
o'chirish mumkin; ular Windows Firewall oynasida ham ko'rinadi.

## Maxfiylik

Standart holatda GeoIP uchun **masofaviy IP manzillar ip-api.com ga yuboriladi**
(ish boshlanishida ogohlantirish chiqadi). Ya'ni siz qaysi serverlarga
ulanayotganingiz uchinchi tomonga ko'rinadi.

To'liq oflayn ishlash uchun ikki yo'l bor:

- `--geo off` — joylashuvsiz ishlaydi, hech qanday tashqi so'rov yo'q;
- MaxMind GeoLite2 (bepul ro'yxatdan o'tish) — `GeoLite2-City.mmdb` faylini
  `data/` papkasiga qo'ying va `pip install geoip2` qiling. tmon uni avtomatik
  topadi va onlayn so'rovlarni butunlay to'xtatadi.

## Tuzilishi

| Fayl | Vazifasi |
|---|---|
| `tmon/capture.py` | Npcap sniffer, paket → oqim |
| `tmon/model.py` | Oqim strukturasi, tezlik hisobi, eskilarini tozalash |
| `tmon/resolver.py` | DNS javoblaridan xarita + PTR zaxira |
| `tmon/geo.py` | GeoIP (mmdb yoki ip-api batch) |
| `tmon/procs.py` | Lokal port → jarayon |
| `tmon/ui.py` | Rich jadval, tanlov, tasdiq oynasi |
| `tmon/killer.py` | Ulanishni uzish (`SetTcpEntry`), jarayonni to'xtatish |
| `tmon/firewall.py` | Firewall qoidalari: block / unblock / ro'yxat |
| `tmon/keys.py` | Bloklanmaydigan tugma o'qish |
| `tmon/cli.py` | Argumentlar, asosiy sikl, buyruqlar, hisobot |

## Cheklovlar

- Faqat Windows (Npcap, `SetTcpEntry` va `IsUserAnAdmin` ga bog'liq).
- **Ulanishni uzish (`x`) faqat IPv4/TCP uchun** — UDP va IPv6 uchun `b`
  (bloklash) ishlating. Tugma ularda o'zi ogohlantiradi.
- Egasi aniqlanmagan qisqa umrli UDP soketlar (DNS so'rovi, SSDP) jarayon nomi
  o'rniga `~DNS`, `~SSDP` kabi xizmat nomi bilan ko'rsatiladi. `~` belgisi
  "bu taxmin, jarayon nomi emas" degani. Ular trafikning ~0.3% ini tashkil qiladi.
- Bir paket ikki virtual interfeysda ko'rinsa, ikki marta sanalishi mumkin.
  Aniq o'lchov kerak bo'lsa `-i` bilan bitta interfeysni tanlang.
