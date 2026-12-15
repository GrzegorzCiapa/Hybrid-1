# Hybryda 1 / Hybrid 1: EQRNG v2 (IQM Odra 5) + PQC + HKDF-SHA384 + AES-256-GCM

**[🇵🇱 Wersja polska](#-wersja-polska) · [🇬🇧 English version](#-english-version)**

```
EQRNG v2 (IQM Odra 5, 14.12.2026) ──► ML-KEM-768/1024 + ML-DSA-65/87 ──[HKDF-SHA384, styl TLS 1.3]──► AES-256-GCM
```

---

# 🇵🇱 Wersja polska

Pakiet symulacyjno-pomiarowy do podrozdziału 7.3 pracy inżynierskiej dotyczącej hybrydowych zabezpieczeń łączności krytycznej (Politechnika Wrocławska). Bada postkwantowy kanał wzorowany na protokole TLS 1.3 (`TLS_AES_256_GCM_SHA384`), zasilany danymi losowymi **EQRNG v2 z komputera kwantowego IQM Spark „Odra 5” (kampanie z 14.12.2026)**.

### Najważniejsze wnioski (przebieg produkcyjny z 15.12.2026)
- **Czas sesji CPU (1 rdzeń P):** pełny model handshake’u 1-RTT (`HKDF-SHA384`, 4 rozdzielone klucze `c_hs / s_hs / c_ap / s_ap`, `CertificateVerify` włączone do transkryptu przed `Finished` obu stron) zajmuje **0,55 ms (`547,7 µs`, `1 635` sesji/s wg średniej)** dla **D1 (NIST L3)** oraz **0,69 ms (`689,4 µs`, `1 280` sesji/s wg średniej)** dla **D2 (NIST L5)** — **D1 jest 3,08× szybszy** niż klasyczny standard `A1` z RSA-3072 (`1,69 ms`) i **13,67× szybszy** niż `A3` z RSA-4096 (`7,49 ms`), natomiast **D2 jest 10,86× szybszy** niż `A3`.
- **Izolowany narzut źródła EQRNG (bootstrap CI 95%, 2000 prób):** różnica median `D1 vs C1` wynosi **+5,2 µs (+0,95%, CI 95%: [−11,6; +21,7] µs)**, `D2 vs C2`: **+1,7 µs (+0,25%, CI 95%: [−11,2; +14,1] µs, $p_{\text{MW}} = 0{,}220$)**, a `D3 vs B`: **+24,3 µs (+3,74%, CI 95%: [+6,7; +38,5] µs, $p_{\text{MW}} = 0{,}0022$)**. W `D1 vs C1` test Manna–Whitneya ($p = 0{,}0051$) wykrywa przesunięcie całego rozkładu o ok. 8–10 µs pochodzące z warstwy callbacku `ctypes`, podczas gdy CI 95% różnicy median obejmuje `0` wskutek wielomodalności wywołanej losowaniem z odrzuceniami w `ML-DSA-65`; bezpośrednia kontrola obu wariantów przez callback (`D1 vs C1-CB`) daje **+2,0 µs (+0,36%, CI 95%: [−16,8; +19,2] µs, $p_{\text{MW}} = 0{,}456$)**, co potwierdza brak mierzalnego narzutu samej puli EQRNG.
- **Warstwa danych i porównanie na równym buforze:** na strumieniu `256 MiB` (`16 KiB` rekordy, pamięć podręczna L1) `AES-256-GCM` osiąga **49,16 Gb/s** bez rotacji, **47,04 Gb/s** przy standardowym `TLS 1.3 KeyUpdate` co `64 MiB` (`0 B` entropii) oraz **47,33 Gb/s** (`ML-KEM-768`) i **46,95 Gb/s** (`ML-KEM-1024`) przy pełnym ponownym uzgodnieniu PFS co `64 MiB` (`384 B` entropii z kluczem początkowym). Na identycznym buforze równym puli 5Q (**`216 384 B`**) `AES-256-GCM` osiąga **43,82 Gb/s** wobec **22,22 Gb/s** dla szyfru jednorazowego `OTP` (NumPy XOR).
- **Smart Grid i model E2E 100 Mb/s:** w trybie sesyjnym `AES-256-GCM` spełnia limit `3 ms` zarówno lokalnie (`max = 79,3 / 683,2 µs`), jak i w modelu E2E 100 Mb/s (`95,5 / 699,4 µs`), przy ramce `176 B ≤ 1500 B`. Natomiast po doliczeniu serializacji L2 `100 Mb/s` (`model_e2e_max_100Mbps_us`) wariant `ML-DSA-65` per ramka osiąga **`3 059,7 µs` (przekracza `3 ms`)**, a pełny PQC per ramka **`2 457,5 µs`** (przy jednoczesnym przekroczeniu MTU L2 `1500 B`).
- **Model analityczny sieci (realne łańcuchy X.509 v3 DER):** przy transferze `100 MiB` na łączu `1 Gb/s (RTT 2 ms)` bez strat pakiety postkwantowe z pełnym łańcuchem PKI (`Scenariusz II`, łańcuch DER `11 320 B` dla L3 i `15 236 B` dla L5) obniżają efektywny goodput względem `A2` jedynie o **0,27% (`D1`)** i **0,30% (`D2`)**. Przy krótkiej wiadomości `1 KiB` spadek goodputu w Scenariuszu II wynosi **26,17%** (`ΔTTLB = +35,44%`), a dla `1 MiB` — **9,78%** (`ΔTTLB = +10,85%`). Przy **5% strat** w modelu `handshake_only` spadek goodputu dla `100 MiB` rośnie do **7,29% (`D1`)**, natomiast przy uwzględnieniu degradacji okna TCP w fazie danych (model Padhye) efektywna przepustowość spada do **2,43 Mb/s** dla wszystkich zestawów.
- **Budżet i tempo generacji EQRNG v2 Odra 5:** jedna kampania `5Q (B_5q)` dostarcza **`216 384 B` (`211,31 KiB`)** materiału po kondycjonowaniu, co przy rotacji PFS co `1 GiB` (`96 B` / rotację) pozwala zabezpieczyć **`2,20 TiB`** ruchu (dźwignia klucza **`11 184 811 : 1`** względem OTP). Zmierzona wydajność ścianowa (wall-clock) kampanii `4Q` (**`1 012,59 bit/s`**) i `5Q` (**`1 505,82 bit/s`**, czas QPU **`1 629,57 bit/s`**) **przewyższa próg `894,07 bit/s`** wymagany do ciągłego zasilania łącza `10 Gb/s` z rotacją PFS co `1 GiB` (kampania `3Q` z 1 strumieniem osiąga `431,21 bit/s` wall / `577,92 bit/s` QPU, co wystarcza do łącza `4,82–6,46 Gb/s`).

---

## 1. Architektura i model bezpieczeństwa

Pakiet implementuje **model handshake’u 1-RTT w stylu TLS 1.3** odpowiadający zestawowi `TLS_AES_256_GCM_SHA384` (RFC 8446 §4.4, §5.3, §7.1):

1. **Wymiana klucza (Warstwa 1):** `ML-KEM-768` / `ML-KEM-1024` (FIPS 203) lub klasyczne/hybrydowe `X25519`, `ECDH P-256/P-521`, `X25519MLKEM768`.
2. **Uwierzytelnienie i PKI (Warstwa 2):** `ML-DSA-65` / `ML-DSA-87` (FIPS 204), `ECDSA P-256`, `RSA-PSS 3072/4096`. Generowany w Scenariuszu II łańcuch X.509 v3 DER (`Root CA → Intermediate CA → Server Leaf`) służy do pomiaru realnego rozmiaru na drucie i czasu weryfikacji dwóch podpisów DER, natomiast sam model `tls13_handshake` przesyła w komunikacie `Certificate` surowe `server_pk` (nie klucz liścia X.509). Funkcja `verify_x509_chain` sprawdza parsowanie DER (`leaf` i `intermediate`), zgodność DN `issuer`/`subject`, okno ważności liścia i pośredniego wobec `2026-12-15 00:00 UTC`, flagi `BasicConstraints.ca` oraz oba podpisy, natomiast pomija `path_length`, `KeyUsage`, `SAN`, zgodność `AKI/SKI`, ważność certyfikatu `Root` oraz listy `CRL/OCSP`.
3. **Harmonogram kluczy `HKDF-SHA384` i porządek transkryptu:**
   - Pełny łańcuch `Early Secret` → `Handshake Secret` (`c hs traffic`, `s hs traffic`) → `Master Secret` (`c ap traffic`, `s ap traffic`), gwarantujący 4 kryptograficznie rozdzielone klucze i wektory IV (z weryfikacją KAT względem RFC 8448 §3 dla `SHA-256` oraz testami `SHA-384`).
   - Komunikat `CertificateVerify` jest podpisywany nad `TH(ClientHello..Certificate)` i **włączany do transkryptu przed obliczeniem `server Finished`** (`HMAC-SHA384`, 48 B), szyfrowanego kluczem `server_hs_keys`. Klient wysyła `client Finished` pod `client_hs_keys`, a ruch aplikacyjny korzysta wyłącznie z `client_ap_keys` / `server_ap_keys`. W modelu `tls13_handshake` szyfrowanie AEAD obejmuje komunikaty `Finished` obu stron (z pominięciem szyfrowania rekordów `EncryptedExtensions`/`Certificate`/`CertificateVerify`, co przy ~49 Gb/s dodaje `< 2 µs`).
4. **Ochrona rekordów i strażnik `NonceReuseGuard`:** `AES-256-GCM` z deterministycznym `nonce = IV ⊕ seq` (RFC 8446 §5.3). Moduł `NonceReuseGuard` przechwytuje wywołania AEAD i weryfikuje **zero powtórzeń par `(klucz, nonce)`** w całym kodzie i benchmarkach (RFC 5116 §5.1.1). Unikalność `(key, nonce)` nawet w trybie powtórzeń puli benchmarkowej gwarantują monotoniczne liczniki połączeń i ramek/powtórzeń w obrębie procesu (`_HANDSHAKE_CONN_SEQ`, `frame_counter`, `rep_idx`, `rekey_idx`) oraz ciągłe liczniki `seq` w `RecordProtector`.
5. **Wstrzyknięcie entropii EQRNG i izolacja losowości:**
   - Generator `liboqs` jest podmieniany przez `OQS_randombytes_custom_algorithm` (`ctypes`), z zerowaniem bufora przy błędzie, trybem *fail-closed* (`EntropyExhaustedError`) i gwarantowanym przywróceniem systemowego RNG w bloku `finally`.
   - Metoda `EQRNGEntropyPool.reset()` jest **domyślnie zablokowana** (`allow_replay=False` → `RuntimeError`); izolowana kopia końcowych `8 192 B` (`[208 192, 216 384)`) jest używana przez `verify_eqrng_injection` (`allow_replay=False`), podczas gdy pula benchmarkowa w trybie `reproducible_benchmark_mode=True` odczytuje pełne `216 384 B` z zawijaniem (cofaniem offsetu).
   - W wariantach **D1** i **D2** 100% losowości sesji (`ML-KEM`, `ML-DSA` oraz `ClientHello.random` i `ServerHello.random`) pochodzi z puli EQRNG (zero wywołań `os.urandom`). W wariancie przejściowym **D3** losowość `ML-KEM-768`, `ML-DSA-65` i `Hello.random` pochodzi z EQRNG, natomiast efemeryczny udział `X25519` korzysta z wewnętrznego DRBG OpenSSL.

### Pobór entropii z puli EQRNG (zmierzony, identyczny dla L3 i L5)

| Operacja | Klient | Serwer | Łącznie |
|---|---:|---:|---:|
| Prymitywy PQC w sesji (`ML-KEM.KeyGen` 64 B + `Encaps` 32 B + `ML-DSA.Sign` 32 B) | 64 B | 64 B | **128 B** |
| Pełny handshake TLS z `ClientHello.random` (32 B) i `ServerHello.random` (32 B) z EQRNG | 96 B | 96 B | **192 B** |
| Ponowne uzgodnienie PFS ML-KEM w kanale AEAD (`pfs_mlkem_rekey`) | 64 B | 32 B | **96 B** |
| Rotacja przy stałym kluczu publicznym ML-KEM (`Encaps`) | 0 B | 32 B | **32 B** |
| Standardowy `TLS 1.3 KeyUpdate` (RFC 8446 §4.6.3, `HKDF-Expand-Label`) | 0 B | 0 B | **0 B** |
| `ML-DSA.KeyGen` (klucz długoterminowy certyfikatu, jednorazowo poza sesją) | — | 32 B | **32 B** |

---

## 2. Dane wejściowe EQRNG v2 (`Data/`)

Pliki w katalogu `Data/` pochodzą z rozstrzygających kampanii pomiarowych z **14.12.2026** na procesorze kwantowym **IQM Spark „Odra 5”** (z losowanymi rolami kubitów i weryfikacją integralności SHA-256 względem manifestów JSON przy każdym uruchomieniu; brak cichej ekstrapolacji):

| Pula | Kampania | Plik i manifest | Strumienie prywatne | Rozmiar | Odrzucone bity końcowe | $\min H_{\min}^{\text{MCV}}$ [b/b] | $\min(512 \cdot H_{\min})$ [b] | Rata wall / QPU [b/s] |
|---|---|---|---:|---:|---:|---:|---:|---:|
| **3Q** | `A_3q` | `pool_3q.bin` + `pool_3q_manifest.json` | 1 (`S_priv_1`) | 75 520 B (73,75 KiB) | 485 b | 0,9793 | 501,39 b ($\ge 320$) | 431,21 / 577,92 |
| **4Q** | `C_4q` | `pool_4q.bin` + `pool_4q_manifest.json` | 2 (`S_priv_1..2`) | 153 536 B (149,94 KiB) | 1 020 b | 0,9709 | 497,08 b ($\ge 320$) | 1 012,59 / 1 120,82 |
| **5Q** | `B_5q` | `pool_5q.bin` + `pool_5q_manifest.json` | 3 (`S_priv_1..3`) | **216 384 B (211,31 KiB)** | 933 b | 0,9595 | 491,26 b ($\ge 320$) | **1 505,82 / 1 629,57** |

> **Zastrzeżenie metodologiczne (SP 800-90B i jawność danych):** Pule zawierają **klucze kondycjonowane stanowiące jawne dane testowe** (`SHA-256` z bloków 512 → 256 bitów; operator QPU zna surowe wyniki pomiarów). Estymator MCV (NIST SP 800-90B §6.3.1) stanowi górne oszacowanie min-entropii i nie zastępuje pełnej baterii 10 estymatorów non-IID SP 800-90B, a samo haszowanie `SHA-256` nie dowodzi pełnej entropii (wymaga $\ge 320$ bitów min-entropii na blok 512-bitowy zgodnie z SP 800-90B §3.1.5.1.2).

---

## 3. Struktura repozytorium

```
Hybryda 1/
├── run_hybrid1.py                  # punkt wejścia: weryfikacja manifestów, 52 testy krypto, benchmarki, eksport
├── requirements.txt                # przypięte wersje zależności Pythona
├── README.md                       # dokumentacja projektu i wyników (PL / EN)
├── .vscode/
│   ├── launch.json                 # konfiguracje uruchomieniowe (przenośne ${command:python.interpreterPath})
│   └── settings.json               # domyślne zmienne środowiskowe (OQS_INSTALL_PATH)
├── Data/                           # zweryfikowane pule EQRNG v2 (14.12.2026), manifesty i headline.json
│   ├── pool_3q.bin, pool_3q_manifest.json
│   ├── pool_4q.bin, pool_4q_manifest.json
│   ├── pool_5q.bin, pool_5q_manifest.json
│   └── headline.json
├── hybrid1/
│   ├── __init__.py                 # wersja pakietu (2.0.0)
│   ├── entropy_pool.py             # Moduł 1: EQRNGEntropyPool (fail-closed, blokada reset), manifesty, hak ctypes
│   ├── crypto_schemes.py           # Moduł 2: KEM, podpisy, X.509 v3 DER, HKDF-SHA384, NonceReuseGuard, 52 testy
│   ├── benchmarks.py               # Moduł 3: pomiary CPU, KeyUpdate vs PFS ML-KEM, OTP, Smart Grid, bootstrap CI
│   ├── network_model.py            # Moduł 4: model TCP/TLS (handshake_only oraz model strat Padhye), budżet EQRNG
│   └── reporting.py                # Moduł 5: introspekcja środowiska, JSON, CSV, LaTeX (UTF-8), 4 wykresy PNG
├── tests/
│   └── test_hybrid1_audit.py       # 10 testów regresyjnych pytest (KAT, brak kolizji nonce, geometria wykresów, higiena)
└── hybrid1_results/                # artefakty pełnego przebiegu pomiarowego
```

---

## 4. Wymagania i uruchamianie

### Wymagania
- Windows 11 x64 (lub Linux/macOS z natywną biblioteką `liboqs 0.16.0`),
- Python ≥ 3.10 (w pomiarach: Python `3.14.9`, `OpenSSL 3.5.9`),
- Pakiety z `requirements.txt`:
  ```powershell
  python -m pip install -r requirements.txt
  ```
- Natywna biblioteka `liboqs 0.16.0` wskazana zmienną `OQS_INSTALL_PATH` (domyślnie `%USERPROFILE%\_oqs`).

### Uruchamianie pomiarów i testów
```powershell
pytest -v                                                     # 10 testów regresyjnych audytu
python run_hybrid1.py --quick --out hybrid1_results_quick     # szybki test dymny całego potoku (~15 s)
python run_hybrid1.py                                         # pełny przebieg pomiarowy (~100 s) -> hybrid1_results/
python run_hybrid1.py --report-only                           # odtworzenie CSV, LaTeX i PNG z results.json
```

---

## 5. Wyniki pełnego przebiegu (`15.12.2026`, `N = 1000`, `256 MiB × 5`)

### 5.1. Czas CPU handshake’u w stylu TLS 1.3 (`HKDF-SHA384`) i walidacja X.509 v3 DER

![Czas handshake'u](hybrid1_results/fig1_cpu_handshake_comparison.png)

| Zestaw | KEM [µs] | Podpis [µs] | HKDF-SHA384+AEAD [µs] | Mediana [µs] | p95 [µs] | p99 [µs] | Sesje/s | Łańcuch X.509 DER [B] | Weryfikacja X.509 [µs] |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| A1 X25519 + RSA-3072 | 97,7 | 1 438,9 | 146,8 | 1 688,5 | 2 191,2 | 2 528,6 | 567 | 2 579 | 140,1 |
| A2 ECDH P-256 + ECDSA P-256 | 147,8 | 85,3 | 142,9 | 382,1 | 430,1 | 585,6 | 2 542 | 1 078 | 164,6 |
| A3 ECDH P-521 + RSA-4096 | 4 562,6 | 2 702,2 | 164,0 | 7 487,7 | 8 291,7 | 8 832,2 | 131 | 3 091 | 193,2 |
| B X25519 + ML-KEM-768 + ML-DSA-65 | 195,9 | 287,3 | 151,5 | 649,8 | 1 067,0 | 1 550,5 | 1 405 | 11 320 | 199,4 |
| C1 ML-KEM-768 + ML-DSA-65 (OS) | 93,3 | 289,6 | 149,8 | 542,5 | 894,7 | 1 217,8 | 1 700 | 11 320 | 199,3 |
| C2 ML-KEM-1024 + ML-DSA-87 (OS) | 133,3 | 390,4 | 154,3 | 687,7 | 1 221,2 | 1 521,5 | 1 318 | 15 236 | 295,8 |
| **D1 Hybryda 1 – L3 (EQRNG)** | **99,0** | **285,2** | **152,2** | **547,7** | **992,3** | **1 399,8** | **1 635** | **11 320** | **199,6** |
| **D2 Hybryda 1 – L5 (EQRNG)** | **137,8** | **388,1** | **154,4** | **689,4** | **1 131,7** | **1 614,4** | **1 280** | **15 236** | **294,4** |
| **D3 Hybryda 1 + X25519 (EQRNG)** | **201,8** | **295,9** | **154,1** | **674,1** | **1 142,4** | **1 451,3** | **1 369** | **11 320** | **199,0** |
| C1-OSSL [kontrola OpenSSL 3.5] | 213,5 | 574,0 | 150,5 | 944,8 | 1 998,3 | 2 735,2 | 920 | 11 320 | 269,0 |
| C2-OSSL [kontrola OpenSSL 3.5] | 298,2 | 715,0 | 154,3 | 1 176,3 | 2 270,9 | 3 126,2 | 749 | 15 236 | 394,1 |
| C1-CB [kontrola callbacku `ctypes`] | 97,8 | 287,1 | 151,4 | 545,7 | 987,3 | 1 282,9 | 1 654 | 11 320 | 199,5 |

> **Noty do wyników handshake:**
> - **Platforma Windows:** Na systemie Windows (kompilator MSVC) `liboqs 0.16.0` wykonuje przenośny kod C bez asemblerowych ścieżek AVX2 (które są aktywne na Linuksie/macOS). Względna kolejność `A2` (`382,1 µs`) względem `D1` (`547,7 µs`) jest zatem zachowawczym oszacowaniem dla platformy Windows.
> - **Metryka `Sesje/s` (`Handshake/s`):** Wartość stanowi odwrotność średniej arytmetycznej (`1e6 / mean_us`), a nie mediany (np. dla `D1`: `1 635` hs/s ze średniej `611,55 µs`, wobec `1 826` hs/s z mediany `547,65 µs`).
> - **Próbka odstająca `D2`:** Średnia (`781,2 µs`), odchylenie standardowe (`708,6 µs`) oraz `1 280` sesji/s dla `D2` obejmują pojedynczy pik wywłaszczenia systemu operacyjnego (`21,8 ms`, iteracja nr 534 / indeks `533`), bez żadnego wpływu na medianę (`689,4 µs`).

### 5.2. Izolowany narzut źródła entropii EQRNG (bootstrap CI 95%)

| Porównanie | Wariant [µs] | Odniesienie [µs] | Δ mediany [µs] | CI 95% [µs] | Δ [%] | CI 95% [%] | $p_{\text{MW}}$ |
|---|---:|---:|---:|---:|---:|---:|---:|
| D1 vs C1 (L3) | 547,7 | 542,5 | +5,2 | [−11,6; +21,7] | +0,95% | [−2,11%; +4,07%] | 0,0051 |
| D2 vs C2 (L5) | 689,4 | 687,7 | +1,7 | [−11,2; +14,1] | +0,25% | [−1,61%; +2,08%] | 0,2201 |
| D3 vs B (hybryda) | 674,1 | 649,8 | +24,3 | [+6,7; +38,5] | +3,74% | [+1,02%; +5,99%] | 0,0022 |
| C1-CB vs C1 (sam callback) | 545,7 | 542,5 | +3,2 | [−12,2; +20,7] | +0,59% | [−2,24%; +3,83%] | 0,0220 |
| **D1 vs C1-CB (pula vs `os.urandom`, oba przez callback)** | **547,7** | **545,7** | **+2,0** | **[−16,8; +19,2]** | **+0,36%** | **[−3,02%; +3,53%]** | **0,4557** |

### 5.3. Warstwa danych: `TLS 1.3 KeyUpdate` vs `PFS ML-KEM re-keying` oraz równy bufor `216 384 B`

![Warstwa danych i Smart Grid](hybrid1_results/fig3_dataplane_rekeying_and_ot.png)

| Mechanizm | Rotacja / bufor | Rotacji | Entropia EQRNG [B] | Przepustowość [MiB/s] | Przepustowość [Gb/s] |
|---|---|---:|---:|---:|---:|
| AES-256-GCM (strumień 256 MiB, L1 cache) | brak rotacji | 0 | 0 | 5 860,6 | **49,16** |
| TLS 1.3 KeyUpdate (RFC 8446 §4.6.3) | co 64 MiB | 3 | 0 | 5 607,2 | **47,04** |
| TLS 1.3 KeyUpdate (RFC 8446 §4.6.3) | co 16 MiB | 15 | 0 | 5 631,5 | 47,24 |
| TLS 1.3 KeyUpdate (RFC 8446 §4.6.3) | co 1 MiB | 255 | 0 | 5 184,0 | 43,49 |
| PFS ML-KEM-768 re-keying (EQRNG) | co 64 MiB | 3 | 384 | 5 641,7 | **47,33** |
| PFS ML-KEM-768 re-keying (EQRNG) | co 16 MiB | 15 | 1 536 | 5 498,2 | 46,12 |
| PFS ML-KEM-768 re-keying (EQRNG) | co 1 MiB | 255 | 24 576 | 3 330,1 | 27,93 |
| PFS ML-KEM-1024 re-keying (EQRNG) | co 64 MiB | 3 | 384 | 5 597,3 | **46,95** |
| PFS ML-KEM-1024 re-keying (EQRNG) | co 16 MiB | 15 | 1 536 | 5 304,7 | 44,50 |
| PFS ML-KEM-1024 re-keying (EQRNG) | co 1 MiB | 255 | 24 576 | 2 897,4 | 24,31 |
| **AES-256-GCM (równy bufor puli 5Q)** | **216 384 B** | — | **0** | **5 224,3** | **43,82** |
| **OTP (E), XOR NumPy (pełna pula 5Q)** | **216 384 B** | — | **216 384** | **2 649,0** | **22,22** |

> *Uwaga dotycząca warstwy danych:* funkcja `pfs_mlkem_rekey` mierzy lokalny koszt obu operacji KEM w jednym procesie (`96 B` entropii na rotację plus `96 B` klucza początkowego), podczas gdy standardowy `TLS 1.3 KeyUpdate` nie zużywa entropii (`0 B`).

### 5.4. Smart Grid / IEC 61850 (ramka `160 B`, lokalny czas CPU vs twardy limit `3 ms` i MTU L2)

| Metoda (zakres pomiaru: lokalny CPU) | N | Mediana [µs] | p99 [µs] | Max [µs] | $n \ge 3$ ms | Max $< 3$ ms | Ramka [B] | Zgodność z MTU L2 ($\le 1500$ B) | E2E 100 Mb/s [µs] | Żywotność puli 5Q @ 1 kHz |
|---|---:|---:|---:|---:|---:|:---:|---:|:---:|---:|---:|
| AES-256-GCM: szyfrowanie + tag (klucz sesji `c_ap`) | 10 000 | 0,90 | 1,00 | 79,30 | 0 | tak | 176 | **tak** | 95,5 | $\infty$ (0 B/ramkę) |
| AES-256-GCM: nadawca + odbiorca (`seal + open`, `s_ap`) | 10 000 | 1,70 | 2,00 | 683,20 | 0 | tak | 176 | **tak** | 699,4 | $\infty$ (0 B/ramkę) |
| ML-DSA-65 Sign + Verify per ramka (EQRNG) | 3 000 | 280,85 | 982,40 | 2 780,10 | 0 | tak* | 3 469 | **NIE (> 1500 B)** | **3 059,7 (> 3 ms)** | 6,76 s |
| ML-KEM-768 + ML-DSA-65 + AES-GCM per ramka (EQRNG) | 3 000 | 410,30 | 1 157,81 | 1 994,90 | 0 | tak* | 5 757 | **NIE (> 1500 B)** | 2 457,5 | 1,69 s |

*\* Pomiar obejmuje wyłącznie lokalne operacje kryptograficzne na CPU (bez serializacji na łączu, przełączania L2 i stosu systemu czasu rzeczywistego). Kolumna `E2E 100 Mb/s` (`model_e2e_max_100Mbps_us`, `source="model"`) dolicza czas serializacji L2 przy `100 Mb/s` (`+279,6 µs` dla `ML-DSA-65`, co daje `3 059,7 µs > 3 ms`, oraz `+462,6 µs` dla pełnego PQC per ramka, dając `2 457,5 µs`). Warianty PQC per ramka przekraczają ponad dwu- i trzykrotnie limit ramki Ethernet L2 GOOSE (`1500 B`) oraz wyczerpują pulę 5Q w kilka sekund.*

### 5.5. Model analityczny sieci: `ΔTTLB` oraz `ΔGoodput`

![Model analityczny TTLB](hybrid1_results/fig2_ttlb_amortization.png)

**Łącze `1 Gb/s (RTT 2 ms)`, Scenariusz II (pełny łańcuch X.509 v3 DER):**

| Rozmiar danych | Straty 0%: Goodput A2 / D1 [Mb/s] | Straty 0%: `ΔTTLB` D1 vs A2 | Straty 0%: `ΔGoodput` D1 vs A2 | Straty 5% (`handshake_only`): `ΔGoodput` D1 vs A2 | Straty 5% (model Padhye z fazą danych): Goodput D1 [Mb/s] |
|---|---:|---:|---:|---:|---:|
| **1 KiB** | 1,25 / 0,92 | +35,44% | **−26,17%** | −66,96% | 0,07 |
| **1 MiB** | 390,68 / 352,45 | +10,85% | **−9,78%** | −58,73% | 2,36 |
| **100 MiB** | 957,78 / 955,24 | +0,27% | **−0,27%** | **−7,29%** | **2,43** |

### 5.6. Budżet entropii EQRNG v2 Odra 5 i bilans czasowy względem `10 Gb/s @ 1 GiB`

![Dźwignia klucza](hybrid1_results/fig4_entropy_leverage_odra5.png)

| Pula (kampania) | Rozmiar | Sesje PQC (128 B) | Pełne sesje TLS (192 B) | Rotacje PFS (96 B: K 64 B / S 32 B) | Ruch PFS @ 64 MiB | Ruch PFS @ 1 GiB | Rata wall / QPU [b/s] | Pokrycie `894,07 b/s` (10 Gb/s @ 1 GiB) | Maks. łącze (wall) |
|---|---:|---:|---:|---:|---:|---:|---:|:---:|---:|
| **3Q (`A_3q`)** | 75 520 B | 590 | 393 | 786 (K: 1 180 / S: 2 360) | 49,12 GiB | 786,00 GiB (0,77 TiB) | 431,21 / 577,92 | nie (48,2% wall) | 4,82 Gb/s |
| **4Q (`C_4q`)** | 153 536 B | 1 199 | 799 | 1 599 (K: 2 399 / S: 4 798) | 99,94 GiB | 1,56 TiB | 1 012,59 / 1 120,82 | **TAK (+13,3%)** | **11,33 Gb/s** |
| **5Q (`B_5q`)** | 216 384 B | 1 690 | 1 127 | 2 254 (K: 3 381 / S: 6 762) | 140,88 GiB | **2,20 TiB** | **1 505,82 / 1 629,57** | **TAK (+68,4%)** | **16,84 Gb/s** |

> *Uwaga dotycząca schematu `results.json` (`entropy_budget`):* pole `sessions_full` zachowane dla zgodności wstecznej oznacza sesje PQC (`128 B`), natomiast pełne sesje TLS z `Hello.random` (`192 B`) raportowane są jako `sessions_full_tls_joint`.

---

# 🇬🇧 English version

Simulation and benchmarking suite for Section 7.3 of an engineering thesis on hybrid post-quantum security for critical-infrastructure communications (Wrocław University of Science and Technology). It evaluates a **TLS 1.3-style (`TLS_AES_256_GCM_SHA384`) post-quantum channel** seeded with **EQRNG v2 conditioned pools from the IQM Spark "Odra 5" quantum processor (14 Dec 2026 campaigns)**.

### Key findings (`N = 1000`, `256 MiB × 5`, 15 Dec 2026 run)
- **Single-core CPU handshake (`HKDF-SHA384`, 4 separated traffic keys, `CertificateVerify` bound before `Finished`):** **0.55 ms (`547.7 µs`, `1,635` hs/s from arithmetic mean)** for **D1 (NIST L3)** and **0.69 ms (`689.4 µs`, `1,280` hs/s from mean)** for **D2 (NIST L5)** — **D1 is 3.08× faster** than classical `A1` (`X25519 + RSA-3072`, `1.69 ms`) and **13.67× faster** than `A3` (`ECDH P-521 + RSA-4096`, `7.49 ms`), while **D2 is 10.86× faster** than `A3`. Note that `Handshake/s` is `1e6 / mean_us` (e.g. `1,635` hs/s from `611.55 µs` mean vs `1,826` hs/s from `547.65 µs` median for `D1`), and `D2`'s mean (`781.2 µs`), std (`708.6 µs`), and `1,280` hs/s include a single OS preemption spike (`21.8 ms`, index `533`), with no impact on the median (`689.4 µs`).
- **EQRNG entropy overhead (bootstrap 95% CI, 2,000 resamples):** `D1 vs C1` median difference is **+5.2 µs (+0.95%, 95% CI: [−11.6, +21.7] µs)**, `D2 vs C2` is **+1.7 µs (+0.25%, 95% CI: [−11.2, +14.1] µs, $p_{\text{MW}} = 0.220$)**, and `D3 vs B` is **+24.3 µs (+3.74%, 95% CI: [+6.7, +38.5] µs, $p_{\text{MW}} = 0.0022$)**. In `D1 vs C1`, Mann–Whitney (`p = 0.0051`) detects a ~8–10 µs whole-distribution shift from the `ctypes` callback layer while the median-difference 95% CI spans `0` due to `ML-DSA-65` rejection-sampling multimodality; comparing both via callback (`D1 vs C1-CB`) yields **+2.0 µs (+0.36%, 95% CI: [−16.8, +19.2] µs, $p_{\text{MW}} = 0.456$)**, confirming zero measurable overhead from the EQRNG pool itself.
- **Data plane & equal-buffer comparison (`216,384 B`):** `AES-256-GCM` over `256 MiB` (`16 KiB` L1-hot records) reaches **49.16 Gb/s** without rotation, **47.04 Gb/s** with standard `TLS 1.3 KeyUpdate` every `64 MiB` (`0 B` entropy), and **47.33 / 46.95 Gb/s** with authenticated `PFS ML-KEM-768/1024` re-keying every `64 MiB` (`384 B` entropy including initial key; `pfs_mlkem_rekey` measures both KEM sides locally in one process). On the exact 5Q buffer size (**`216,384 B`**), `AES-256-GCM` achieves **43.82 Gb/s** vs **22.22 Gb/s** for `OTP` (NumPy XOR).
- **Smart Grid & E2E `100 Mb/s` model:** session-mode `AES-256-GCM` stays under `3 ms` both locally (`max = 79.3 / 683.2 µs`) and in the `100 Mb/s` E2E model (`95.5 / 699.4 µs`, `176 B <= 1500 B` L2 MTU). Adding `100 Mb/s` L2 serialization (`model_e2e_max_100Mbps_us`) pushes per-frame `ML-DSA-65` to **`3,059.7 µs` (exceeding `3 ms`)** and full per-frame PQC to **`2,457.5 µs`** (while violating the `1500 B` L2 MTU).
- **Analytical network model (real DER-encoded X.509 v3 chains):** for `100 MiB` over `1 Gb/s (RTT 2 ms)` at `0%` loss with full PKI chains (`Scenario II`, `11,320 B` DER chain for L3 and `15,236 B` for L5), effective goodput drops by only **0.27% (`D1`)** and **0.30% (`D2`)** vs `A2` (`−26.17%` at `1 KiB`, `−9.78%` at `1 MiB`). At `5%` loss, `handshake_only` goodput drop for `100 MiB` is **7.29%**, while accounting for TCP data-phase loss (Padhye model) bounds goodput to **2.43 Mb/s**.
- **Odra 5 v2 entropy budget & real-time rate:** one `5Q (B_5q)` acquisition (**`216,384 B` = `211.31 KiB`**) protects **`2.20 TiB`** under `1 GiB` PFS rotation (key leverage ratio **`11,184,811 : 1`** vs OTP; in `results.json`, `sessions_full` aliases `128 B` PQC sessions while full `192 B` TLS sessions are `sessions_full_tls_joint`). Measured wall-clock generation rates for `4Q` (**`1,012.59 bit/s`**) and `5Q` (**`1,505.82 bit/s`** wall / **`1,629.57 bit/s`** QPU server execution) exceed the **`894.07 bit/s`** threshold required to sustain `10 Gb/s` with `1 GiB` PFS rotation (`16.84 Gb/s` sustained capacity for `5Q`).
- **Methodological scope (X.509, AEAD, and pool isolation):** the generated DER chain (`Root → Intermediate → Leaf`) measures realistic DER chain size and two-signature verification time, whereas `tls13_handshake` places raw `server_pk` in `Certificate`; `verify_x509_chain` checks DER parsing, `issuer`/`subject` DNs, leaf/intermediate validity against `2026-12-15 00:00 UTC`, `BasicConstraints.ca`, and both signatures (omitting `path_length`, `KeyUsage`, `SAN`, `AKI/SKI`, root validity, and `CRL/OCSP`). `tls13_handshake` AEAD-encrypts both `Finished` messages (omitting EE/Cert/CV encryption, which adds `< 2 µs` at ~49 Gb/s). Verification runs on an isolated copy of the final `8,192 B` (`[208,192, 216,384)`, `allow_replay=False`), while the benchmark pool reads the full `216,384 B` with offset replay (`reproducible_benchmark_mode=True`), keeping `(key, nonce)` unique via monotonic per-process connection and frame/repetition counters.

### Quick start
```powershell
python -m pip install -r requirements.txt
pytest -v
python run_hybrid1.py
```
