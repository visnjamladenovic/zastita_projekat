# PDF Threat Analyzer

Prototip sistema za detekciju zlonamernih PDF dokumenata kombinovanjem
**statičke** i **dinamičke** analize.

---

## Arhitektura sistema

```
pdf_analyzer/
├── analyzer.py          ← Jezgro sistema (statička + dinamička analiza)
├── demo_generator.py    ← Generiše demo PDF-ove za testiranje
├── server.py            ← Flask API (HTTP interfejs)
├── dashboard.html       ← Web UI za vizuelizaciju rezultata
└── demo_pdfs/
    ├── benign_demo.pdf   ← Čist poslovni dokument (skor: 0-15)
    └── malicious_demo.pdf ← Dokument sa exploit signature-ima (skor: 100)
```

---

## Pokretanje

### 1. Instalacija zavisnosti
```bash
pip install pdfminer.six pikepdf PyMuPDF reportlab flask flask-cors
```

### 2. Generisanje demo PDF-ova
```bash
python3 demo_generator.py
```

### 3. Pokretanje API servera
```bash
python3 server.py
# Server sluša na http://localhost:5050
```

### 4. Otvaranje dashboard-a
Otvoriti `dashboard.html` u browseru.

### 5. CLI analiza (bez servera)
```bash
python3 analyzer.py putanja/do/fajla.pdf
```

---

## Kriterijumi klasifikacije

### Pragovi rizika

| Nivo    | Opseg | Opis |
|---------|-------|------|
| CLEAN   | 0–20  | Nema sumnjivih indikatora |
| LOW     | 20–40 | Manji sumnjivi indikatori |
| MEDIUM  | 40–65 | Više sumnjivih karakteristika |
| HIGH    | 65–85 | Ozbiljni malware indikatori |
| CRITICAL| 85–100| Aktivni exploit vektori |

### Statički indikatori (weight-ovi)

| Indikator                | Weight | Objašnjenje |
|--------------------------|--------|-------------|
| `/Launch` akcija         | 25     | Direktno pokretanje eksternih programa |
| JavaScript prisutan      | 30     | Primarni vektor napada u PDF-u |
| Obfuskovani JS           | 20     | Sakrivanje malicioznog koda |
| `OpenAction`/`AA`        | 20     | Auto-izvršavanje pri otvaranju |
| XFA forma                | 20     | XML Forms Architecture exploit vektor |
| Embedded fajl            | 15     | Potencijalni payload |
| Visoka entropija stream  | 15     | Enkriptovani/kompresovani payload |
| `util.printf` overflow   | 25     | CVE-2008-2992 signature |
| Sumnjivi stream filteri  | 15     | Obfuskacija (JBIG2, ASCII85...) |

### Dinamički indikatori (behavior emulation)

| Indikator               | Weight | Opis |
|-------------------------|--------|------|
| Pokretanje procesa      | 35     | `app.exec()` poziv |
| Mrežni zahtev           | 25     | HTTP/SOAP/submitForm |
| `util.printf` overflow  | 25     | Buffer overflow pokušaj |
| `Collab.getIcon`        | 25     | CVE-2009-0927 exploit |
| Pristup fajl sistemu    | 20     | `exportDataObject` itd. |
| `media.newPlayer`       | 20     | CVE-2009-4324 exploit |

### Chain bonusi
- **JS + OpenAction** = +15 (klasični napadački pattern)
- **EmbeddedFile + OpenAction** = +20 (dropper pattern)

---

## Metodologija analize

### Statička analiza
1. **Header analiza** – validacija PDF signature i EOF markera
2. **pikepdf prolaz** – iteracija svih PDF objekata, detekcija JS/akcija/embedded fajlova
3. **Entropy analiza** – Shannon entropija stream objekata (>7.2 = sumnjivo)
4. **Regex pattern matching** – poznate CVE signature u JS kodu
5. **Obfuskacija detekcija** – hex density, Unicode escape sekvence, dugački stringovi
6. **PyMuPDF dopuna** – linkovi, URL analiza, anotacije

### Dinamička analiza (behavior emulation)
1. **JS emulacija** – prolaz kroz ekstraktovani JS kod, prepoznavanje opasnih API poziva
2. **Strukturna dedukcija** – zaključivanje ponašanja iz statičkih indikatora
   - `/Launch` → `process_spawn_attempt`
   - `EmbeddedFile + OpenAction` → dropper pattern
   - `/SubmitForm` → `network_request_attempt`

---

## Demo dokumenti

### benign_demo.pdf
- Poslovni finansijski izveštaj
- Metadata: creator = "ReportGenerator v2.1"
- Nema JavaScript-a, nema akcija, nema embedded fajlova
- **Očekivani skor: 0–15 (CLEAN)**

### malicious_demo.pdf
Sadrži sledeće indikatore (bez funkcionalnog payloada):
- 4 JavaScript objekta sa poznatim CVE signature-ima
- `OpenAction` koji automatski pokreće JS pri otvaranju
- `Collab.getIcon()` – CVE-2009-0927 signature
- `media.newPlayer()` – CVE-2009-4324 signature
- `util.printf("%4096.4096d")` – CVE-2008-2992 signature
- `submitForm` ka eksternom URL-u
- Embedded fajl (`update.exe`)
- XFA forma
- **Očekivani skor: 100 (CRITICAL)**

---

## API dokumentacija

### `POST /analyze`
Upload i analiza PDF fajla.

```bash
curl -X POST http://localhost:5050/analyze \
  -F "file=@dokument.pdf"
```

### `GET /demo`
Analiza oba demo fajla.

```bash
curl http://localhost:5050/demo
```

### `GET /health`
Health check.

---

## Ograničenja prototipa

- **Dinamička analiza** je emulacija, ne prava sandbox izvršavanja
  (prava sandbox zahteva izolovan PDF renderer)
- Enkriptovani PDF-ovi se ne mogu dublje analizirati
- Obfuskovani JS može zaobići regex pattern matching
- Nema detekcije baziranih na potpisu (hash blacklist)

## Moguća proširenja

- Integracija sa VirusTotal API-jem (hash lookup)
- Prava sandbox (Docker + headless Chromium/Poppler)
- ML klasifikator na feature vektorima (n-gram, entropija, broj objekata)
- YARA rules za poznate malware familije
