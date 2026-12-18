# NV ProjectLab — Network Traffic Analysis

> NV ProjectLab Cybersecurity Track · İştirakçı ID: `NVPL-L4N7Q9` · Müəllif: Murad Islamzada ([muradislamzada](https://github.com/muradislamzada))

> ⚠️ **Təhlükəsizlik qaydası:** Bu layihədə heç bir real şəbəkə trafiki tutulmayıb (sniff edilməyib) və
> heç bir xarici/icazəsiz sistemə qoşulma olmayıb. `lab/sample_capture.pcap` tamamilə **sintetik**-dir:
> `lab/generate_pcap.py` paketləri Python-da əl ilə qurur (Scapy) və birbaşa fayla yazır.
> Bütün IP ünvanları [RFC 5737](https://www.rfc-editor.org/rfc/rfc5737) "sənəd üçün ayrılmış"
> diapazondandır (`192.0.2.0/24`), domen adı (`secure-bank.example`) uydurmadır.
> `tests/verify.py` yalnız bu lokal faylı oxuyur, heç bir şəbəkə əməliyyatı aparmır.

---

## Mündəricat

1. [Layihə haqqında](#1-layihə-haqqında)
2. [Test mühiti](#2-test-mühiti)
3. [PCAP-in strukturu və protokol bölgüsü](#3-pcap-in-strukturu-və-protokol-bölgüsü)
4. [Tapıntı: HTTP-də açıq mətn login məlumatı](#4-tapıntı-http-də-açıq-mətn-login-məlumatı)
5. [Müqayisə: eyni məlumat HTTPS üzərində](#5-müqayisə-eyni-məlumat-https-üzərində)
6. [Niyə HTTPS vacibdir](#6-niyə-https-vacibdir)
7. [Wireshark ilə əl ilə yoxlama](#7-wireshark-ilə-əl-ilə-yoxlama)
8. [Avtomatik yoxlama](#8-avtomatik-yoxlama)
9. [Layihə strukturu](#9-layihə-strukturu)

---

## 1. Layihə haqqında

Tapşırıq şəbəkə trafikini tutmaq, protokolları tanımaq, nümunə tutulmada şifrəsiz göndərilən məlumatı
(HTTP login) tapmaq və `HTTPS`-in niyə vacib olduğunu izah etməkdir.

Real şəbəkəyə çıxmadan, tam reproduksiya oluna bilən nəticə əldə etmək üçün trafik **sintetik**
yaradılıb: `lab/generate_pcap.py` bir "login səhifəsi" ssenarisini (DNS axtarışı → TCP handshake →
HTTP `GET /` → HTTP `POST /login` → TCP bağlanma → eyni ssenarinin HTTPS portunda görünüşü) Scapy ilə
paket-paket qurur və `.pcap` formatında yazır. Nəticə Wireshark-da adi tutulmuş fayl kimi açılır.

---

## 2. Test mühiti

| Komponent | Seçim | Səbəb |
|---|---|---|
| Paket qurma/analiz | **Scapy 2.7** (Python) | Paketləri əl ilə qurmağa və PCAP oxumağa/yazmağa imkan verir, əlavə sistem aləti tələb etmir |
| Format | `.pcap` (libpcap) | Wireshark/tshark ilə birbaşa açıla bilən standart format |
| Əl ilə yoxlama | **Wireshark** (istəyə bağlı) | Paketlərə filtr tətbiq edib vizual yoxlamaq üçün ([7-ci bölmə](#7-wireshark-ilə-əl-ilə-yoxlama)) |
| Yoxlama | Python 3 + Scapy | `tests/verify.py` üçün |

### Qurulma

```bash
pip install -r scripts/requirements.txt   # scapy, markdown2, xhtml2pdf
python3 lab/generate_pcap.py              # lab/sample_capture.pcap yaradır
```

---

## 3. PCAP-in strukturu və protokol bölgüsü

```
 0  DNS Qry  secure-bank.example.
 1  DNS Ans  192.0.2.20
 2  TCP  192.0.2.10:51000 > 192.0.2.20:80  S
 3  TCP  192.0.2.20:80 > 192.0.2.10:51000  SA
 4  TCP  192.0.2.10:51000 > 192.0.2.20:80  A
 5  TCP  192.0.2.10:51000 > 192.0.2.20:80  PA  [HTTP GET /]
 6  TCP  192.0.2.20:80 > 192.0.2.10:51000  PA  [HTTP 200 OK]
 7  TCP  192.0.2.10:51000 > 192.0.2.20:80  A
 8  TCP  192.0.2.10:51000 > 192.0.2.20:80  PA  [HTTP POST /login]
 9  TCP  192.0.2.20:80 > 192.0.2.10:51000  PA  [HTTP 302 Found]
10  TCP  192.0.2.10:51000 > 192.0.2.20:80  A
11  TCP  192.0.2.10:51000 > 192.0.2.20:80  FA
12  TCP  192.0.2.20:80 > 192.0.2.10:51000  FA
13  TCP  192.0.2.10:51000 > 192.0.2.20:80  A
14  TCP  192.0.2.10:51001 > 192.0.2.20:443 S
15  TCP  192.0.2.20:443 > 192.0.2.10:51001 SA
16  TCP  192.0.2.10:51001 > 192.0.2.20:443 A
17  TCP  192.0.2.10:51001 > 192.0.2.20:443 PA  [TLS ClientHello]
18  TCP  192.0.2.20:443 > 192.0.2.10:51001 PA  [TLS ServerHello]
19  TCP  192.0.2.10:51001 > 192.0.2.20:443 PA  [TLS Application Data]
```

| Protokol | Paket sayı | Qeyd |
|---|---|---|
| DNS (53/udp) | 2 | `secure-bank.example` → `192.0.2.20` axtarışı |
| TCP / HTTP (80/tcp) | 12 | Tam handshake + `GET` + `POST /login` + teardown |
| TCP / HTTPS (443/tcp) | 6 | Handshake + TLS record-ların görünüşü (ClientHello/ServerHello/Application Data) |

---

## 4. Tapıntı: HTTP-də açıq mətn login məlumatı

Paket 8-in (`POST /login`) `Raw` yükü **tam oxunaqlı ASCII mətndir**:

```
POST /login HTTP/1.1
Host: secure-bank.example
Content-Type: application/x-www-form-urlencoded
Content-Length: 35

username=alice&password=Summer2024!
```

Serverin cavabı (paket 9) da sessiya cookie-sini açıq göstərir:

```
HTTP/1.1 302 Found
Server: NVPL-Lab-Server/1.0
Set-Cookie: session=0f3b9c2a7e1d4a5b8c6d9e0f1a2b3c4d
Location: /dashboard
```

**Risk: Critical** (OWASP A02 — Cryptographic Failures / A07 — Identification & Authentication
Failures). Şəbəkədəki istənilən tərəf (ictimai Wi-Fi-dakı başqa cihaz, kompromis olunmuş router,
MITM mövqeyində dayanan hücumçu) bu paketi passiv dinləməklə **istifadəçi adını, şifrəni və
sessiya cookie-sini** birbaşa oxuya bilər — heç bir deşifrə tələb olunmur, çünki məlumat heç vaxt
şifrələnməyib. `tests/verify.py`-dəki `VULN-1` yoxlaması bunu avtomatik sübut edir (test məlumatı
sintetikdir, real istifadəçi/şifrə deyil).

---

## 5. Müqayisə: eyni məlumat HTTPS üzərində

Paket 19 (`TLS Application Data`, eyni ssenari 443/tcp portunda) belə başlayır:

```
17 03 03 00 33 <... tesadufi/sifrelenmish baytlar ...>
```

- `0x17` = TLS record növü: **Application Data** (artıq şifrələnmiş istifadəçi məlumatı).
- `0x03 0x03` = TLS versiyası (1.2 handshake-də istifadə olunan dəyər).
- Qalan baytlar simmetrik şifrə ilə şifrələnmiş olduğundan **struktursuz görünür** — nə `username=`,
  nə `password=`, nə də HTTP başlıqları açıq şəkildə görünmür.

`tests/verify.py`-dəki `FIX-1` yoxlaması məhz bunu təsdiqləyir: eyni ssenari 443-də iken açıq mətn
axtarışı **uğursuz olur** (tapılmır), yəni ötürülən bayt axını passiv dinləmə ilə oxunaqlı deyil.

> **Qeyd:** Bu PCAP-da TLS record-ların forması (bayt tərtibatı) real TLS-ə bənzədilib ki, Wireshark-ın
> protokol ağacında `Application Data` kimi tanınsın, amma handshake-in riyazi məzmunu (açar
> mübadiləsi və s.) real TLS sessiyası deyil — məqsəd yalnız "görünüş fərqini" göstərməkdir.

---

## 6. Niyə HTTPS vacibdir

| | HTTP | HTTPS |
|---|---|---|
| Nəqliyyat şifrələnməsi | Yox | Var (TLS 1.2/1.3) |
| Server kimliyinin təsdiqi | Yox (hər kəs "mən serveramam" deyə bilər) | Var (sertifikat zənciri ilə) |
| Passiv dinləməyə qarşı | Həssasdır | Qorunur |
| Aktiv MITM-ə qarşı (sertifikat yoxlanırsa) | Həssasdır | Qorunur |
| Bütövlük (ötürmə zamanı dəyişdirilməyə qarşı) | Yox | Var (AEAD şifrələrlə) |

**Nəticə:** istənilən login/sessiya/şəxsi məlumat daşıyan HTTP endpoint-i production-da **həmişə**
HTTPS arxasında olmalıdır; bundan əlavə `Strict-Transport-Security` (HSTS) başlığı brauzeri HTTP-yə
geri düşməkdən çəkindirir. Bu mövzu [Task 1 — bölmə 7](https://github.com/muradislamzada/task-01-linux-networking-fundamentals#7-http--https--ssh--dns-in-rolu)-də
port/protokol səviyyəsində, burada isə paket səviyyəsində göstərilir.

---

## 7. Wireshark ilə əl ilə yoxlama

```bash
wireshark lab/sample_capture.pcap
# və ya başlıqsız CLI üçün:
tshark -r lab/sample_capture.pcap
```

Faydalı filtrlər:

| Filtr | Nə göstərir |
|---|---|
| `http.request.method == "POST"` | Yalnız `POST /login` sorğusu |
| `http contains "password"` | Gövdəsində "password" sözü olan HTTP paketləri |
| `tcp.port == 443` | Yalnız HTTPS trafiki (şifrələnmiş görünən) |
| `dns` | Yalnız DNS sorğu/cavabları |
| `tcp.flags.syn == 1 && tcp.flags.ack == 0` | Yalnız handshake-in ilk `SYN` paketləri |

Wireshark-da `POST /login` paketinin üzərinə sağ klikləyib **Follow → TCP Stream** seçsəniz, tam
`username=alice&password=Summer2024!` mətnini aydın görəcəksiniz — bu, tapşırıqda tələb olunan
"unencrypted data tapmaq" addımının əl ilə sübutudur.

---

## 8. Avtomatik yoxlama

```bash
pip install -r scripts/requirements.txt
python3 lab/generate_pcap.py   # PCAP-i yenidən yaradır (sabit seed, eyni nəticə)
python3 tests/verify.py        # analiz edir və tapıntıları təsdiqləyir
```

Real nəticə:

```
[PASS] CAP-1   pcap faylinda paket sayi (>0) -> 20 paket
[PASS] CAP-2   protokol bolgusu (TCP/UDP/DNS) -> TCP=18 UDP=2 DNS=2
[PASS] CAP-3   DNS sorgusunda domen adi oxunur -> secure-bank.example
[PASS] VULN-1  HTTP (port 80) -> acig metnde login melumati tapilir -> username='alice' password=***********
[PASS] FIX-1   HTTPS (port 443) -> ayni melumat acig metnde GORUNMUR -> TLS record basligi=0x170303, acig metn tapildimi=False

Neticeler: 5/5 keciddi.
```

Skript əvvəlcə bütün paketlərin IP ünvanlarının RFC 5737 sənəd-diapazonunda olduğunu yoxlayır
(`guard_synthetic_only`) və əks halda dərhal dayanır — beləliklə real/naməlum trafik heç vaxt
"analiz edilmiş" kimi qəbul olunmur.

### Məhdudiyyətlər (dürüst qeyd)

- Bu, real şəbəkə kartından tutulmuş trafik deyil, Scapy ilə əl ilə qurulmuş sintetik ssenaridir —
  TCP ardıcıllıq nömrələri və TLS handshake-in riyazi məzmunu sadələşdirilib.
- Məqsəd konkret CVE və ya real TLS implementasiyasını sınamaq deyil, **protokol səviyyəsində
  şifrəli/şifrəsiz fərqini** və tutulan trafikin necə analiz olunduğunu göstərməkdir.

---

## 9. Layihə strukturu

```
task-02-network-traffic-analysis/
├── lab/
│   ├── generate_pcap.py        # sintetik PCAP generatoru (Scapy, heç bir real trafik yoxdur)
│   └── sample_capture.pcap     # yaradılan nümunə tutulma (20 paket)
├── tests/
│   └── verify.py               # avtomatik analiz + tapıntı təsdiqi
├── scripts/
│   ├── render_report_pdf.py    # README.md -> PDF
│   ├── requirements.txt
│   └── fonts/                  # DejaVu Sans (azad lisenziya)
├── Task02_Network_Traffic_Analysis_Report.pdf
├── .gitignore
├── .gitattributes
└── README.md
```
