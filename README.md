# Hybryda 1 / Hybrid 1: EQRNG (IQM Odra 5) + PQC + AES-256-GCM

**[🇵🇱 Polski](#-wersja-polska) · [🇬🇧 English](#-english-version)**

```
EQRNG (IQM Odra 5) ──► ML-KEM-768/1024 + ML-DSA-65/87 ──[HKDF-SHA256, TLS 1.3]──► AES-256-GCM
```

---

# 🇵🇱 Wersja polska

Pakiet symulacyjno-pomiarowy do podrozdziału 7.3 pracy inżynierskiej o hybrydowych zabezpieczeniach łączności krytycznej (Politechnika Wrocławska). Bada postkwantowy kanał zgodny z TLS 1.3, w którym **cała losowość kryptograficzna pochodzi z komputera kwantowego IQM Odra 5**.

Pytanie badawcze:

> Czy zastąpienie obecnych zabezpieczeń sieciowych architekturą Hybrydy 1 pozwala **utrzymać wysoką przepustowość** szybkich łączy komunikacji krytycznej?

**Odpowiedź: tak.**
- Przy dużych transferach na łączu 1 Gb/s spadek efektywnej przepustowości nie przekracza **0,3%**.
- Pełna sesja postkwantowa trwa **0,43 ms (L3)** i **0,56 ms (L5)** na jednym rdzeniu, czyli 3,7 razy szybciej niż obecny standard z RSA-3072.
- Jedna seria pomiarów na Odrze 5 (209,44 KB entropii) chroni do **2,18 TB** ruchu, co daje dźwignię klucza **11 184 811 : 1** względem szyfru OTP.

Powiązane repozytorium (generacja entropii EQRNG na Odrze 5, rozdz. 7.2): [EQRNG-Protocol-on-IQM-spark-Odra-5](https://github.com/GrzegorzCiapa/EQRNG-Protocol-on-IQM-spark-Odra-5)

## Spis treści

1. [Architektura](#1-architektura)
2. [Badane zestawy](#2-badane-zestawy)
3. [Struktura plików](#3-struktura-plików)
4. [Wymagania i instalacja](#4-wymagania-i-instalacja)
5. [Uruchamianie](#5-uruchamianie)
6. [Metodyka](#6-metodyka)
7. [Wyniki](#7-wyniki)
8. [Ograniczenia](#8-ograniczenia)

## 1. Architektura

Układ odwzorowuje nawiązanie połączenia w protokole TLS 1.3 w zwykłej sieci klasycznej:

1. **ML-KEM** (FIPS 203) uzgadnia jednorazowy sekret sesyjny, co daje utajnienie przekazywania (PFS).
2. **ML-DSA** (FIPS 204) w komunikacie CertificateVerify podpisuje całą dotychczasową wymianę i potwierdza tożsamość serwera.
3. **HKDF-SHA256** wyprowadza klucze ruchu zgodnie z harmonogramem kluczy TLS 1.3 (RFC 8446 §7.1).
4. **AES-256-GCM** chroni rekordy do 16 KB z 16-bajtowym znacznikiem. Nonce = IV ⊕ numer rekordu (RFC 8446 §5.3), więc nie zużywa entropii.

Generator liczb losowych natywnej biblioteki liboqs jest podmieniany przez `OQS_randombytes_custom_algorithm` (callback `ctypes`) tak, aby czytał bajty **wyłącznie z puli Odry 5**. Pula działa w trybie *fail-closed*: każdy bajt jest użyty raz, sekwencyjnie, a wyczerpanie puli zgłasza `EntropyExhaustedError` i odrzuca wynik operacji. Po zakończeniu przywracany jest generator systemowy.

**Pobór entropii z Odry 5** (zmierzony, identyczny dla L3 i L5):

| Operacja | Bajty z puli |
|---|---:|
| ML-KEM KeyGen (ziarno d‖z) | 64 B |
| ML-KEM Encaps | 32 B |
| ML-DSA Sign (tryb *hedged*, parametr rnd) | 32 B |
| **Pełna sesja** | **128 B** |
| Rotacja klucza z nową parą ML-KEM (PFS) | 96 B |
| Rotacja przy stałym kluczu publicznym | 32 B |
| ML-DSA KeyGen (klucz certyfikatu, jednorazowo, poza sesją) | 32 B |

## 2. Badane zestawy

| ID | KEM + podpis | Źródło losowości | Rola |
|---|---|---|---|
| A1 | X25519 + RSA-3072 (PSS) | systemowe | obecny standard |
| A2 | ECDH P-256 + ECDSA P-256 | systemowe | obecny standard, 128 bitów; **punkt odniesienia** |
| A3 | ECDH P-521 + RSA-4096 (PSS) | systemowe | klasyczny, wysoki poziom bezpieczeństwa |
| B | X25519MLKEM768 + ML-DSA-65 | systemowe | kontrola dla D3 |
| C1 | ML-KEM-768 + ML-DSA-65 (NIST L3) | systemowe (RNG liboqs) | grupa kontrolna PQC |
| C2 | ML-KEM-1024 + ML-DSA-87 (NIST L5) | systemowe (RNG liboqs) | grupa kontrolna PQC |
| **D1** | ML-KEM-768 + ML-DSA-65 (L3) | **EQRNG Odra 5** | **Hybryda 1** |
| **D2** | ML-KEM-1024 + ML-DSA-87 (L5) | **EQRNG Odra 5** | **Hybryda 1** |
| **D3** | X25519MLKEM768 + ML-DSA-65 | **EQRNG Odra 5** | **Hybryda 1, wariant przejściowy** |
| E | OTP (XOR, klucz 1:1) | EQRNG Odra 5 | szyfr jednorazowy, odniesienie |
| C1-OSSL, C2-OSSL | jak C1/C2, ML-KEM/ML-DSA z OpenSSL 3.5.9 | systemowe | kontrola backendu |
| C1-CB | jak C1, `os.urandom` podawane przez callback `ctypes` | systemowe | koszt samego mechanizmu callbacku |

**Rozmiary struktur na łączu** (zmierzone na obiektach z `crypto_schemes.py`):

| Zestaw | Udział klienta | Udział serwera | Podpis | Klucz publiczny (SPKI) |
|---|---:|---:|---:|---:|
| A1 | 32 B | 32 B | 384 B | 422 B |
| A2 | 65 B | 65 B | ok. 71 B | 91 B |
| A3 | 133 B | 133 B | 512 B | 550 B |
| B, D3 | 1 216 B | 1 120 B | 3 309 B | 1 974 B |
| C1, D1 | 1 184 B | 1 088 B | 3 309 B | 1 974 B |
| C2, D2 | 1 568 B | 1 568 B | 4 627 B | 2 614 B |

## 3. Struktura plików

```
Hybryda 1/
├── run_hybrid1.py              # punkt wejścia: testy, pomiary, model sieci, eksport
├── README.md
├── .vscode/
│   ├── launch.json             # konfiguracje: pełny / quick / report-only
│   └── settings.json           # interpreter Pythona i OQS_INSTALL_PATH
├── Data/                       # dane wejściowe EQRNG z Odry 5 (tylko odczyt)
│   ├── eqrng_3q.bin            # S_Q2 serii 3Q, 75 744 B (już skondycjonowany)
│   ├── eqrng_4q.bin            # S_Q2 serii 4Q, 73 440 B
│   ├── eqrng_5q.bin            # S_Q2 serii 5Q, 71 488 B
│   ├── sq3_4Q_secret.txt       # ciąg tajny S_Q3 serii 4Q (bity '0'/'1')
│   ├── sq3_5Q_secret.txt       # ciąg tajny S_Q3 serii 5Q
│   └── sq4_5Q_secret.txt       # ciąg tajny S_Q4 serii 5Q
├── hybrid1/
│   ├── __init__.py             # wersja pakietu (1.0.0)
│   ├── entropy_pool.py         # Moduł 1: pula EQRNG i podpięcie pod RNG liboqs
│   ├── crypto_schemes.py       # Moduł 2: KEM, podpisy, zestawy, handshake TLS 1.3, test 44 sprawdzeń
│   ├── benchmarks.py           # Moduł 3: pomiary CPU, data plane, OTP, Smart Grid
│   ├── network_model.py        # Moduł 4: model TCP (TTLB, goodput), budżet entropii, KLR
│   └── reporting.py            # Moduł 5: środowisko, JSON, CSV, LaTeX, wykresy
└── hybrid1_results/            # wyniki (nadpisywane przy każdym przebiegu)
```

### Dane wejściowe (`Data/`)

Każda pula pochodzi z jednej serii **1,3 mln pomiarów** protokołu EQRNG na procesorze IQM Odra 5. Seria n-kubitowa daje n−2 ciągi tajne. Pliki `.bin` to ciąg S_Q2, skopiowany z pliku `eqrng_certified_key.bin` z Etapu 2 (repozytorium EQRNG) i już skondycjonowany. Pliki `.txt` zawierają surowe bity kolejnych ciągów i są kondycjonowane przy wczytywaniu funkcją **SHA-256 (512 → 256 bitów)**, identycznie jak w Etapie 2.

| Pula | Skład | Rozmiar |
|---|---|---:|
| 3Q | S_Q2 | 75 744 B = 73,97 KB |
| 4Q | S_Q2 ‖ S_Q3 | 146 880 B = 143,44 KB |
| 5Q | S_Q2 ‖ S_Q3 ‖ S_Q4 | 214 464 B = 209,44 KB |

Do pomiarów używana jest pula **5Q**.

### Moduły (`hybrid1/`)

| Plik | Zawartość |
|---|---|
| `entropy_pool.py` | `EQRNGEntropyPool`: pula bajtów w trybie *fail-closed* (wyczerpanie zgłasza `EntropyExhaustedError`, bez zawijania). Wczytywanie `.bin` wprost, a `.txt` przez kondycjoner SHA-256. `reset()` i `snapshot()` służą tylko benchmarkom, a każde użycie jest logowane. `eqrng_as_oqs_rng(pool)` podpina pulę pod `OQS_randombytes_custom_algorithm` (`ctypes.CFUNCTYPE`) i w bloku `finally` przywraca RNG `"system"`. `liboqs_info()` sprawdza wersję i dostępne algorytmy natywnego liboqs. |
| `crypto_schemes.py` | Warstwa 1 (KEM/KA): X25519, ECDH P-256/P-521, ML-KEM (liboqs i OpenSSL), X25519MLKEM768. Warstwa 2 (podpis): ECDSA P-256, RSA-PSS 3072/4096, ML-DSA (liboqs i OpenSSL), ECDSA+ML-DSA-65. Warstwa 3: harmonogram kluczy TLS 1.3, `RecordProtector`, `tls13_handshake()`, `build_suites()`, `OTPCipher`. Test `verify_eqrng_injection()` z 44 sprawdzeniami. |
| `benchmarks.py` | `BenchConfig`, przypięcie procesu do rdzenia wydajnościowego (P) i wyłączenie EcoQoS, `measure_ns()` (`perf_counter_ns`, GC wyłączony). Pomiary operacji elementarnych, handshake’u, narzutu EQRNG, przepustowości AES-256-GCM z rotacją klucza, OTP i ramki Smart Grid 160 B. |
| `network_model.py` | Rozmiary handshake’u mierzone na żywych obiektach, segmentacja TCP, prawdopodobieństwo retransmisji, TTLB i goodput dla 2 scenariuszy, 4 łączy, 8 rozmiarów danych i 5 poziomów strat. Budżet entropii pul 3Q/4Q/5Q i współczynnik dźwigni klucza (KLR). |
| `reporting.py` | Zbieranie danych o środowisku (CPU, flagi AES-NI/AVX2 przez CPUID, wersje bibliotek) i eksport wszystkich wyników. |

### Wyniki (`hybrid1_results/`)

| Plik | Zawartość |
|---|---|
| `results.json` | Komplet surowych wyników: `meta`, `environment`, `pools` (rozmiary i SHA-256 segmentów), `verification` (44 sprawdzenia i zmierzony pobór bajtów), `benchmarks`, `network` (z założeniami modelu), `entropy_budget`. Z tego pliku odtwarzane są wszystkie pozostałe. |
| `run.log` | Pełny log przebiegu (poziom DEBUG, w tym resety puli). |
| `benchmark_cpu_layers.csv` | Operacje elementarne i handshake: mean/median/std/p95/p99/min/max, rozbicie na fazy, handshake/s, rozmiary udziałów i podpisów. |
| `benchmark_dataplane_rekeying.csv` | AES-256-GCM 256 MB w rekordach 16 KB przy rotacji klucza, OTP na pełnej puli 5Q i ramka Smart Grid 160 B. |
| `network_goodput_ttlb.csv` | Pełna siatka modelu sieci: łącze × scenariusz × strata × rozmiar danych × zestaw. |
| `entropy_budget_odra5.csv` | Budżet pul 3Q/4Q/5Q dla L3 i L5: sesje, rotacje, chroniona objętość i KLR przy rotacji co 64 MB, 256 MB i 1 GB. |
| `tables_latex.tex` | 8 tabel `booktabs` z polskim formatem liczb (`tab:h1_elementarne`, `tab:h1_handshake`, `tab:h1_narzut_eqrng`, `tab:h1_dataplane`, `tab:h1_smartgrid`, `tab:h1_tcp`, `tab:h1_ttlb`, `tab:h1_budzet`). Włączenie do pracy: `\input{tables_latex}`. |
| `fig1_cpu_handshake_comparison.png` | Mediana handshake’u z rozbiciem na fazy i wąsami p95 oraz liczba sesji na sekundę. |
| `fig2_ttlb_amortization.png` | TTLB w funkcji rozmiaru danych i narzut względem A2. |
| `fig3_dataplane_rekeying_and_ot.png` | (a) przepustowość AES-256-GCM przy rotacji klucza na tle OTP, (b) opóźnienie ramki 160 B na tle limitu 3 ms (IEC 61850). |
| `fig4_entropy_leverage_odra5.png` | Objętość danych chroniona jedną serią 3Q/4Q/5Q: OTP a Hybryda 1. |

## 4. Wymagania i instalacja

| Składnik | Wersja użyta w pracy |
|---|---|
| System | Windows 11 x64 (10.0.26300) |
| Procesor | Intel Core Ultra 5 335 (AES-NI, VAES, SHA-NI) |
| Python | 3.14.9 (Miniconda); wymagane ≥ 3.10 |
| liboqs (natywna DLL) | 0.16.0 |
| liboqs-python | 0.16.0.2 |
| cryptography (OpenSSL 3.5.9, ML-KEM/ML-DSA) | 50.0.0 |
| numpy / scipy / matplotlib | 2.5.4 / 1.18.1 / 3.11.2 |

```powershell
python -m pip install cryptography numpy scipy matplotlib liboqs-python==0.16.0.2
```

Ścieżkę do liboqs wskazuje zmienna `OQS_INSTALL_PATH` (domyślnie `%USERPROFILE%\_oqs`). Pakiet **nie** korzysta z czysto pythonowych implementacji PQC: jeśli natywnego liboqs brakuje albo nie ma w nim wymaganych algorytmów, przebieg zostaje przerwany.

### Budowa liboqs (Windows)

Potrzebne są Visual Studio 2022 lub Build Tools z obciążeniem „Programowanie aplikacji klasycznych w C++”. W **„x64 Native Tools Command Prompt for VS 2022”**:

```bat
cd %USERPROFILE%\_oqs_src
curl -L -o liboqs.zip https://github.com/open-quantum-safe/liboqs/archive/refs/tags/0.16.0.zip
tar -xf liboqs.zip
cmake -S liboqs-0.16.0 -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON ^
      -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF -DOQS_DIST_BUILD=ON ^
      "-DOQS_MINIMAL_BUILD=KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_65;SIG_ml_dsa_87" ^
      -DCMAKE_INSTALL_PREFIX=%USERPROFILE%\_oqs
cmake --build build
cmake --install build
```

Jeśli Smart App Control blokuje `cmake.exe` zainstalowany przez pip, użyj CMake dołączonego do Visual Studio.

## 5. Uruchamianie

W katalogu projektu:

```powershell
python run_hybrid1.py                 # pełne pomiary (ok. 2 min)
python run_hybrid1.py --quick         # szybki test całego potoku (kilkanaście sekund)
python run_hybrid1.py --report-only   # bez pomiarów: odtwarza CSV, LaTeX i PNG z results.json
```

| Flaga | Domyślnie | Znaczenie |
|---|---|---|
| `--data-dir` | `Data` | katalog z plikami EQRNG |
| `--out` | `hybrid1_results` | katalog wyników |
| `--n` | 1000 | liczba iteracji pomiarowych |
| `--warmup` | 50 | iteracje rozgrzewkowe |
| `--n-rsa-keygen` | 100 | iteracje RSA KeyGen |
| `--dataplane-mb` | 256 | rozmiar strumienia data plane [MB] |
| `--reps` | 5 | powtórzenia pomiaru data plane (raportowana mediana) |
| `--quick` | – | małe N, strumień 16 MB, rotacje co 4 MB / 1 MB |
| `--no-pin` | – | bez przypinania procesu do rdzenia P |
| `--report-only` | – | tylko eksport z istniejącego `results.json` |

Przy `--quick` podaj osobny katalog, żeby nie nadpisać pełnych wyników: `python run_hybrid1.py --quick --out hybrid1_results_quick`.

**VS Code:** otwórz folder projektu, wybierz interpreter z zainstalowanym `liboqs-python` i użyj jednej z trzech konfiguracji z `.vscode/launch.json` (pełny, quick, report-only).

> **Pomiarów do pracy nie wykonuj pod debuggerem** (F5): `debugpy` zawyża czasy. Użyj *Run Without Debugging* (Ctrl+F5) albo zwykłego terminala.

**Zalecenia:** plan zasilania „Najwyższa wydajność”, podłączony zasilacz, zamknięte przeglądarki, wstrzymana synchronizacja OneDrive, jeden przebieg naraz. Skrypt sam przypina proces do rdzenia P, podnosi priorytet i wyłącza EcoQoS.

## 6. Metodyka

**Poprawność.** Przed pomiarami uruchamiany jest `verify_eqrng_injection()`. Jeśli którekolwiek z **44 sprawdzeń** nie przejdzie, pomiary są przerywane. W przebiegu do pracy zaliczono 44/44. Test sprawdza m.in.:
- faktyczny pobór bajtów z puli (ML-KEM KeyGen 64 B, Encaps 32 B; ML-DSA KeyGen 32 B, Sign 32 B);
- determinizm po `reset()` (ten sam wycinek puli daje bitowo te same klucze i podpisy) i różność wyników po przesunięciu offsetu;
- zgodność z OpenSSL: klucze odtworzone w OpenSSL z tego samego ziarna EQRNG są identyczne, a OpenSSL weryfikuje podpisy liboqs;
- niejawne odrzucenie zmienionego szyfrogramu ML-KEM (FIPS 203), odrzucenie zmienionej wiadomości lub podpisu przez ML-DSA.Verify, odrzucenie zmienionego szyfrogramu, znacznika i AAD przez AES-256-GCM;
- deterministyczny nonce bez poboru entropii, poprawność OTP, zachowanie *fail-closed* przy wyczerpaniu puli i przywrócenie RNG systemowego.

Wynik wyklucza niejawny udział generatora systemowego w wariantach D.

**Pomiary CPU.** Proces jest przypięty do jednego rdzenia wydajnościowego z wysokim priorytetem, a pomiar korzysta z `perf_counter_ns` przy wyłączonym GC. Dla każdego zestawu wykonano 1000 powtórzeń po 50 rozgrzewkowych (100 dla RSA KeyGen, 3000–10 000 dla ramek Smart Grid). Czas sesji to mediana, a liczba sesji na sekundę to odwrotność średniej.

**Model sieci** (`network_model.py`):
- MTU 1500 B, MSS 1460 B, 40 B nagłówków TCP/IP na segment;
- początkowe okno TCP 10 × MSS = 14 600 B; przekroczenie go przez lot serwera dodaje +1 RTT;
- prawdopodobieństwo retransmisji wiadomości złożonej z *N* segmentów przy stracie *p*: 1 − (1 − *p*)<sup>*N*</sup>, kara w handshake’u P<sub>loss</sub> × RTO<sub>min</sub> (200 ms);
- faza danych: żądanie i odpowiedź (1 RTT), slow start TCP od okna początkowego do BDP, rekordy TLS 16 KB (+22 B);
- **Scenariusz I**: certyfikat zapamiętany w węźle (odwołanie 40 B, RFC 7924), przesyłane są tylko udziały KEM i podpis sesji;
- **Scenariusz II**: prywatne PKI łączności krytycznej, pełny łańcuch leaf + intermediate, czyli 2 klucze publiczne i łącznie 3 podpisy;
- łącza: 1 Mb/s (RTT 20 ms), 100 Mb/s (RTT 10 ms), 1 Gb/s (RTT 2 ms), 10 Gb/s (RTT 1 ms); 8 rozmiarów danych od 250 B do 100 MB; straty 0, 1, 3, 5 i 10%.

**Jednostki:** rozmiary danych i pul w konwencji binarnej (1 KB = 1024 B, 1 MB = 1024² B, 1 GB = 1024³ B, 1 TB = 1024⁴ B), a przepustowości w dziesiętnej (1 Mb/s = 10⁶ bit/s, 1 Gb/s = 10⁹ bit/s).

## 7. Wyniki

Przebieg z 8.12.2026, tryb pełny, czas 105 s.

### 7.1. Czas nawiązania sesji (CPU, 1 rdzeń)

![Czas handshake'u](hybrid1_results/fig1_cpu_handshake_comparison.png)

| Zestaw | KEM [µs] | Podpis [µs] | HKDF+AEAD [µs] | Mediana [ms] | p99 [ms] | Sesje/s |
|---|---:|---:|---:|---:|---:|---:|
| A1 X25519 + RSA-3072 | 96,6 | 1 461,5 | 31,4 | 1,59 | 2,28 | 602 |
| A2 P-256 + ECDSA | 147,7 | 84,4 | 30,0 | 0,26 | 0,43 | 3 646 |
| A3 P-521 + RSA-4096 | 4 672,3 | 3 821,8 | 44,7 | 8,67 | 10,54 | 114 |
| B X25519MLKEM768 + ML-DSA-65 | 194,1 | 289,2 | 32,7 | 0,52 | 1,23 | 1 734 |
| C1 ML-KEM-768 + ML-DSA-65 | 91,8 | 287,1 | 30,4 | 0,42 | 1,06 | 2 148 |
| C2 ML-KEM-1024 + ML-DSA-87 | 131,9 | 393,4 | 31,6 | 0,56 | 1,34 | 1 602 |
| **D1 Hybryda 1 – L3** | 96,1 | 291,1 | 31,6 | **0,43** | 1,03 | **2 091** |
| **D2 Hybryda 1 – L5** | 135,3 | 386,1 | 32,0 | **0,56** | 1,25 | **1 614** |
| **D3 Hybryda 1 + X25519** | 199,9 | 288,9 | 33,6 | **0,53** | 1,20 | **1 692** |
| C1-OSSL | 213,8 | 573,0 | 31,5 | 0,82 | 2,45 | 1 039 |
| C2-OSSL | 299,1 | 713,0 | 32,1 | 1,05 | 2,72 | 841 |

- D1 nawiązuje sesję **3,7 razy szybciej** niż A1, a D2 jest **15,5 razy szybszy** niż A3.
- Szybszy pozostaje tylko A2, który, jak wszystkie zestawy A, jest podatny na algorytm Shora.
- liboqs działa prawie **dwukrotnie szybciej** niż implementacja PQC w OpenSSL 3.5.9.

**Narzut samego źródła entropii Odry 5:**

| Porównanie | Wariant [µs] | Odniesienie [µs] | Δ [µs] | Δ [%] |
|---|---:|---:|---:|---:|
| D1 vs C1 (L3) | 426,3 | 416,6 | 9,7 | 2,33 |
| D2 vs C2 (L5) | 560,6 | 560,2 | 0,4 | 0,06 |
| D3 vs B | 528,2 | 524,8 | 3,5 | 0,67 |
| C1-CB vs C1 (sam callback) | 412,4 | 416,6 | −4,2 | −1,00 |
| D1 vs C1-CB (pula vs `os.urandom`, oba przez callback) | 426,3 | 412,4 | 13,8 | 3,36 |

Podmiana generatora na bufor Odry 5 nie obciąża procesora w mierzalny sposób: różnice rzędu kilku µs mieszczą się w rozrzucie pomiarów.

### 7.2. Efektywna przepustowość sieci i amortyzacja narzutu PQC

![Amortyzacja](hybrid1_results/fig2_ttlb_amortization.png)

**Łącze 1 Gb/s, RTT 2 ms, bez strat; wartości dla Scenariusza I / II:**

| Zestaw | Start | 1 KB [Mb/s] | 1 MB [Mb/s] | 100 MB [Mb/s] | Wydłużenie 100 MB wzgl. A2 |
|---|---|---|---|---|---|
| A2 P-256 + ECDSA | 0,7 / 1,8 KB | 1,30 / 1,28 | 396,0 / 393,5 | 958,1 / 957,9 | 0,00% / 0,00% |
| A1 X25519 + RSA-3072 | 0,9 / 3,3 KB | 1,08 / 1,06 | 372,6 / 370,7 | 956,6 / 956,5 | +0,15% / +0,15% |
| A3 P-521 + RSA-4096 | 1,2 / 4,1 KB | 0,56 / 0,55 | 283,5 / 281,8 | 949,0 / 948,8 | +0,96% / +0,96% |
| **D1 Hybryda 1 – L3** | 5,9 / 17,1 KB | 1,26 / 0,94 | 392,2 / 355,1 | 957,9 / 955,4 | +0,02% / +0,26% |
| **D2 Hybryda 1 – L5** | 8,0 / 23,1 KB | 1,23 / 0,91 | 389,5 / 351,0 | 957,7 / 955,1 | +0,04% / +0,29% |
| **D3 Hybryda 1 + X25519** | 6,0 / 17,1 KB | 1,24 / 0,93 | 390,4 / 353,5 | 957,8 / 955,3 | +0,04% / +0,28% |

**Wydłużenie czasu transmisji 100 MB względem A2 na wszystkich łączach (Scenariusz II, bez strat):**

| Łącze | A1 | A3 | D1 | D2 | D3 |
|---|---:|---:|---:|---:|---:|
| 1 Mb/s (RTT 20 ms) | 0,00% | 0,00% | 0,02% | 0,02% | 0,02% |
| 100 Mb/s (RTT 10 ms) | 0,02% | 0,10% | 0,13% | 0,14% | 0,13% |
| 1 Gb/s (RTT 2 ms) | 0,15% | 0,96% | 0,26% | 0,29% | 0,28% |
| 10 Gb/s (RTT 1 ms) | 1,36% | 8,86% | 1,25% | 1,49% | 1,36% |

**Segmentacja i retransmisje handshake’u:**

| Zestaw | Scen. | Rozmiar | Segmenty | > okno TCP | +RTT | P(retransm.) przy stracie 5% |
|---|:---:|---:|---:|:---:|---:|---:|
| A2 | I / II | 674 / 1 862 B | 3 / 4 | nie / nie | 0 / 0 | 14,3% / 18,5% |
| A1 | I / II | 921 / 3 397 B | 3 / 5 | nie / nie | 0 / 0 | 14,3% / 22,6% |
| D1 | I / II | 6 054 / 17 484 B | 6 / 13 | nie / tak | 0 / 1 | 26,5% / 48,7% |
| D2 | I / II | 8 236 / 23 604 B | 8 / 18 | nie / tak | 0 / 1 | 33,7% / 60,3% |

- W Scenariuszu II start Hybrydy 1 przekracza początkowe okno TCP i dodaje +1 RTT. Przy krótkiej transmisji 1 KB czas przesyłu D1 rośnie względem A2 o **36%** (1 Gb/s) i o **173,6%** (1 Mb/s).
- Zapamiętanie certyfikatów (Scenariusz I) zmniejsza start do 5,9–8,0 KB i usuwa dodatkowy RTT, dzięki czemu już przy 1 KB D1 (1,26 Mb/s) wyprzedza A1 (1,08 Mb/s).
- **Amortyzacja:** przy 100 MB na łączu 1 Gb/s spadek przepustowości wynosi **≤ 0,3%** (Scenariusz II) i **0,02–0,04%** (Scenariusz I). Na łączu 1 Mb/s wydłużenie dla D1 w Scenariuszu II spada do 1,70% dla 1 MB i 0,02% dla 100 MB. Na łączu 10 Gb/s Hybryda 1 przy 100 MB wypada na poziomie A1 i wyraźnie lepiej niż A3.

### 7.3. Szyfrowanie strumienia i rotacja klucza

![Warstwa danych](hybrid1_results/fig3_dataplane_rekeying_and_ot.png)

Strumień 256 MB w rekordach 16 KB, 1 rdzeń, mediana z 5 powtórzeń:

| KEM | Rotacja | Rotacje | Entropia | Przepustowość |
|---|---|---:|---:|---:|
| – | bez rotacji | 0 | 0 B | **49,03 Gb/s** |
| ML-KEM-768 | co 64 MB | 3 | 288 B | **47,11 Gb/s** |
| ML-KEM-768 | co 16 MB | 15 | 1 440 B | 44,67 Gb/s |
| ML-KEM-768 | co 1 MB | 255 | 24 480 B | 28,88 Gb/s |
| ML-KEM-1024 | co 64 MB | 3 | 288 B | **47,22 Gb/s** |
| ML-KEM-1024 | co 16 MB | 15 | 1 440 B | 45,19 Gb/s |
| ML-KEM-1024 | co 1 MB | 255 | 24 480 B | 24,34 Gb/s |
| OTP (E) | cała pula 5Q | – | 214 464 B | 22,02 Gb/s |

- Rotacja co 64 MB obniża przepustowość o ok. 4% (oszacowanie górne). Same trzy wymiany klucza zajmują 0,28 ms (L3) i 0,39 ms (L5), czyli **poniżej 1% czasu szyfrowania**. Resztę stanowią narzut pętli pomiarowej i rozrzut pomiaru.
- Nawet przy rotacji co 1 MB jeden rdzeń przekracza przepustowość łącza 10 Gb/s co najmniej 2,4 razy i jest szybszy od OTP w zastosowanej implementacji (NumPy XOR).

### 7.4. Smart Grid (ramka 160 B, IEC 61850, limit 3 ms)

| Metoda | Mediana | p99 | p99 / limit | Ramka | Wyczerpanie puli 5Q przy 1 kHz |
|---|---:|---:|---:|---:|---:|
| AES-256-GCM, szyfrowanie + tag (klucz sesji) | 0,90 µs | 1,00 µs | 0,03% | 176 B | nigdy (bez entropii) |
| AES-256-GCM, nadawca + odbiorca | 1,70 µs | 1,90 µs | 0,06% | 176 B | nigdy (bez entropii) |
| ML-DSA-65 Sign + Verify dla każdej ramki | 285,8 µs | 959,8 µs | 32,0% | 3 469 B | 6,70 s |
| ML-KEM-768 + ML-DSA-65 + AES dla każdej ramki | 397,5 µs | 1 146,6 µs | 38,2% | 5 757 B | 1,68 s |

Tryb sesyjny Hybrydy 1 spełnia wymagania z ogromnym zapasem. Kryptografia PQC stosowana osobno dla każdej ramki też mieści się w limicie czasu, ale przekracza limit ramki Ethernet (1500 B) i szybko wyczerpuje pulę.

### 7.5. Budżet entropii Odry 5

![Dźwignia klucza](hybrid1_results/fig4_entropy_leverage_odra5.png)

| Pula | Entropia | Pełne sesje | Rotacje PFS (96 B) | Rotacje, stały klucz (32 B) | Ruch, rotacja co 64 MB | Ruch, rotacja co 1 GB | OTP |
|---|---:|---:|---:|---:|---:|---:|---:|
| 3Q | 75 744 B | 591 | 789 | 2 367 | 49,31 GB | 789,00 GB | 73,97 KB |
| 4Q | 146 880 B | 1 147 | 1 530 | 4 590 | 95,62 GB | 1,49 TB | 143,44 KB |
| 5Q | 214 464 B | 1 675 | 2 234 | 6 702 | 139,62 GB | **2,18 TB** | 209,44 KB |

- Fizyczna wydajność Odry 5 to kilka kilobitów na sekundę. Bezpośredni OTP zużyłby całą pulę 5Q w **mniej niż 2 ms** transmisji na łączu 1 Gb/s.
- Rotacja co 1 GB jest ponad 300 razy poniżej granicy TLS 1.3 dla jednego klucza AES-256-GCM (2<sup>24,5</sup> rekordów, ok. 362 GB).
- **Współczynnik dźwigni klucza: 11 184 811 : 1** względem OTP, identyczny dla L3 i L5.
- Przejście z 3 do 5 kubitów zwiększa objętość chronionego ruchu o 183,1%.

### 7.6. Podsumowanie

| Metryka | Wynik Hybrydy 1 |
|---|---|
| Spadek przepustowości sieci, 100 MB, 1 Gb/s | ≤ 0,3% (Scen. II), 0,02–0,04% (Scen. I) |
| Spadek przepustowości szyfrowania, rotacja co 64 MB | ok. 4% (sama wymiana klucza: poniżej 1% czasu) |
| Czas pełnej sesji (1 rdzeń) | 0,43 ms (L3), 0,56 ms (L5) |
| Narzut źródła entropii Odry 5 | ≤ 2,3% (w granicach rozrzutu) |
| Ramka Smart Grid w trybie sesyjnym | p99 = 1,90 µs (0,06% limitu) |
| Ruch chroniony jedną serią 5Q | 2,18 TB |
| Dźwignia klucza względem OTP | 11 184 811 : 1 |

## 8. Ograniczenia

- Wymiana klucza odbywa się w kanale klasycznym, więc **nie wykrywa pasywnego podsłuchu** w światłowodzie. Tę lukę adresuje Hybryda 2 (QKD + AES-256, rozdz. 7.4).
- Pula entropii jest skończona i jednorazowa. Jej odnowienie wymaga nowej serii pomiarów na Odrze 5.
- Przepustowość sieci pochodzi z modelu analitycznego zasilanego zmierzonymi czasami i rozmiarami, a nie z pomiaru na fizycznej sieci.
- liboqs 0.16.0 włącza ścieżki AVX2 dla ML-KEM/ML-DSA tylko na Linuksie i macOS. Na Windows mierzony jest przenośny kod C (MSVC), więc czasy PQC są zachowawczym, górnym oszacowaniem. Kontrolą backendu są zestawy C1-OSSL i C2-OSSL.
- Pomiary wykonano na jednym rdzeniu jednego komputera. Wartości bezwzględne zależą od sprzętu, a wnioski opierają się na porównaniach względnych.

---

# 🇬🇧 English version

A simulation and benchmarking package for section 7.3 of an engineering thesis on hybrid security for critical communications (Wrocław University of Science and Technology). It studies a TLS 1.3-style post-quantum channel in which **all cryptographic randomness comes from the IQM Odra 5 quantum computer**.

Research question:

> Can replacing today's network security with the Hybrid 1 architecture **maintain high throughput** on fast critical-communication links?

**Answer: yes.**
- For large transfers on a 1 Gb/s link the effective throughput drops by at most **0.3%**.
- A full post-quantum session takes **0.43 ms (L3)** and **0.56 ms (L5)** on a single core, 3.7× faster than today's RSA-3072 standard.
- One measurement series on Odra 5 (209.44 KB of entropy) protects up to **2.18 TB** of traffic, a key leverage ratio of **11,184,811 : 1** compared with a one-time pad.

Related repository (EQRNG entropy generation on Odra 5, chapter 7.2): [EQRNG-Protocol-on-IQM-spark-Odra-5](https://github.com/GrzegorzCiapa/EQRNG-Protocol-on-IQM-spark-Odra-5)

## Contents

1. [Architecture](#1-architecture)
2. [Suites](#2-suites)
3. [File layout](#3-file-layout)
4. [Requirements and installation](#4-requirements-and-installation)
5. [Running](#5-running)
6. [Methodology](#6-methodology)
7. [Results](#7-results)
8. [Limitations](#8-limitations)

## 1. Architecture

The setup reproduces the TLS 1.3 handshake on an ordinary classical network:

1. **ML-KEM** (FIPS 203) agrees on an ephemeral session secret, which gives forward secrecy (PFS).
2. **ML-DSA** (FIPS 204) signs the transcript in CertificateVerify and authenticates the server.
3. **HKDF-SHA256** derives the traffic keys following the TLS 1.3 key schedule (RFC 8446 §7.1).
4. **AES-256-GCM** protects records of up to 16 KB with a 16-byte tag. Nonce = IV ⊕ record number (RFC 8446 §5.3), so it uses no entropy.

The random number generator of the native liboqs library is replaced through `OQS_randombytes_custom_algorithm` (a `ctypes` callback) so that it reads bytes **only from the Odra 5 pool**. The pool is *fail-closed*: each byte is used once, in order, and running out raises `EntropyExhaustedError` and discards the result. The system RNG is restored afterwards.

**Entropy drawn from Odra 5** (measured, the same for L3 and L5):

| Operation | Bytes from pool |
|---|---:|
| ML-KEM KeyGen (seed d‖z) | 64 B |
| ML-KEM Encaps | 32 B |
| ML-DSA Sign (*hedged* mode, rnd parameter) | 32 B |
| **Full session** | **128 B** |
| Rekey with a fresh ML-KEM key pair (PFS) | 96 B |
| Rekey with a static public key | 32 B |
| ML-DSA KeyGen (certificate key, once, outside the session) | 32 B |

## 2. Suites

| ID | KEM + signature | Randomness | Role |
|---|---|---|---|
| A1 | X25519 + RSA-3072 (PSS) | system | current standard |
| A2 | ECDH P-256 + ECDSA P-256 | system | current standard, 128-bit; **baseline** |
| A3 | ECDH P-521 + RSA-4096 (PSS) | system | classical, high security level |
| B | X25519MLKEM768 + ML-DSA-65 | system | control for D3 |
| C1 | ML-KEM-768 + ML-DSA-65 (NIST L3) | system (liboqs RNG) | PQC control group |
| C2 | ML-KEM-1024 + ML-DSA-87 (NIST L5) | system (liboqs RNG) | PQC control group |
| **D1** | ML-KEM-768 + ML-DSA-65 (L3) | **EQRNG Odra 5** | **Hybrid 1** |
| **D2** | ML-KEM-1024 + ML-DSA-87 (L5) | **EQRNG Odra 5** | **Hybrid 1** |
| **D3** | X25519MLKEM768 + ML-DSA-65 | **EQRNG Odra 5** | **Hybrid 1, transitional** |
| E | OTP (XOR, 1:1 key) | EQRNG Odra 5 | one-time pad reference |
| C1-OSSL, C2-OSSL | as C1/C2, ML-KEM/ML-DSA from OpenSSL 3.5.9 | system | backend control |
| C1-CB | as C1, `os.urandom` fed through the `ctypes` callback | system | cost of the callback itself |

**On-the-wire sizes** (measured on the objects from `crypto_schemes.py`):

| Suite | Client share | Server share | Signature | Public key (SPKI) |
|---|---:|---:|---:|---:|
| A1 | 32 B | 32 B | 384 B | 422 B |
| A2 | 65 B | 65 B | ~71 B | 91 B |
| A3 | 133 B | 133 B | 512 B | 550 B |
| B, D3 | 1,216 B | 1,120 B | 3,309 B | 1,974 B |
| C1, D1 | 1,184 B | 1,088 B | 3,309 B | 1,974 B |
| C2, D2 | 1,568 B | 1,568 B | 4,627 B | 2,614 B |

## 3. File layout

```
Hybryda 1/
├── run_hybrid1.py              # entry point: tests, benchmarks, network model, export
├── README.md
├── .vscode/
│   ├── launch.json             # configurations: full / quick / report-only
│   └── settings.json           # Python interpreter and OQS_INSTALL_PATH
├── Data/                       # EQRNG input data from Odra 5 (read-only)
│   ├── eqrng_3q.bin            # S_Q2 of the 3Q series, 75,744 B (already conditioned)
│   ├── eqrng_4q.bin            # S_Q2 of the 4Q series, 73,440 B
│   ├── eqrng_5q.bin            # S_Q2 of the 5Q series, 71,488 B
│   ├── sq3_4Q_secret.txt       # secret string S_Q3 of the 4Q series (bits '0'/'1')
│   ├── sq3_5Q_secret.txt       # secret string S_Q3 of the 5Q series
│   └── sq4_5Q_secret.txt       # secret string S_Q4 of the 5Q series
├── hybrid1/
│   ├── __init__.py             # package version (1.0.0)
│   ├── entropy_pool.py         # Module 1: EQRNG pool and liboqs RNG hook
│   ├── crypto_schemes.py       # Module 2: KEMs, signatures, suites, TLS 1.3 handshake, 44-check test
│   ├── benchmarks.py           # Module 3: CPU, data plane, OTP and Smart Grid benchmarks
│   ├── network_model.py        # Module 4: TCP model (TTLB, goodput), entropy budget, KLR
│   └── reporting.py            # Module 5: environment, JSON, CSV, LaTeX, figures
└── hybrid1_results/            # results (overwritten on every run)
```

### Input data (`Data/`)

Each pool comes from one series of **1.3 million measurements** of the EQRNG protocol on the IQM Odra 5 processor. An n-qubit series yields n−2 secret strings. The `.bin` files hold string S_Q2, copied from `eqrng_certified_key.bin` of Stage 2 (EQRNG repository) and already conditioned. The `.txt` files hold the raw bits of the further strings and are conditioned on load with **SHA-256 (512 → 256 bits)**, exactly as in Stage 2.

| Pool | Composition | Size |
|---|---|---:|
| 3Q | S_Q2 | 75,744 B = 73.97 KB |
| 4Q | S_Q2 ‖ S_Q3 | 146,880 B = 143.44 KB |
| 5Q | S_Q2 ‖ S_Q3 ‖ S_Q4 | 214,464 B = 209.44 KB |

The benchmarks use the **5Q** pool.

### Modules (`hybrid1/`)

| File | Contents |
|---|---|
| `entropy_pool.py` | `EQRNGEntropyPool`: a *fail-closed* byte pool (exhaustion raises `EntropyExhaustedError`, no wrap-around). `.bin` files are read as is, `.txt` files go through the SHA-256 conditioner. `reset()` and `snapshot()` exist only for benchmarks, and every use is logged. `eqrng_as_oqs_rng(pool)` hooks the pool into `OQS_randombytes_custom_algorithm` (`ctypes.CFUNCTYPE`) and restores the `"system"` RNG in `finally`. `liboqs_info()` checks the version and algorithms of the native liboqs. |
| `crypto_schemes.py` | Layer 1 (KEM/KA): X25519, ECDH P-256/P-521, ML-KEM (liboqs and OpenSSL), X25519MLKEM768. Layer 2 (signatures): ECDSA P-256, RSA-PSS 3072/4096, ML-DSA (liboqs and OpenSSL), ECDSA+ML-DSA-65. Layer 3: TLS 1.3 key schedule, `RecordProtector`, `tls13_handshake()`, `build_suites()`, `OTPCipher`. The `verify_eqrng_injection()` test with 44 checks. |
| `benchmarks.py` | `BenchConfig`, pinning to a performance (P) core and disabling EcoQoS, `measure_ns()` (`perf_counter_ns`, GC off). Benchmarks of elementary operations, the handshake, EQRNG overhead, AES-256-GCM throughput with rekeying, OTP and the 160 B Smart Grid frame. |
| `network_model.py` | Handshake sizes measured on live objects, TCP segmentation, retransmission probability, TTLB and goodput for 2 scenarios, 4 links, 8 data sizes and 5 loss rates. Entropy budget of the 3Q/4Q/5Q pools and the key leverage ratio (KLR). |
| `reporting.py` | Collects the environment (CPU, AES-NI/AVX2 flags via CPUID, library versions) and exports every result. |

### Results (`hybrid1_results/`)

| File | Contents |
|---|---|
| `results.json` | Full raw results: `meta`, `environment`, `pools` (sizes and SHA-256 of segments), `verification` (44 checks and measured byte draws), `benchmarks`, `network` (with model assumptions), `entropy_budget`. Every other file is rebuilt from it. |
| `run.log` | Full run log (DEBUG level, including pool resets). |
| `benchmark_cpu_layers.csv` | Elementary operations and handshakes: mean/median/std/p95/p99/min/max, phase breakdown, handshakes/s, share and signature sizes. |
| `benchmark_dataplane_rekeying.csv` | AES-256-GCM over 256 MB in 16 KB records with rekeying, OTP over the whole 5Q pool, and the 160 B Smart Grid frame. |
| `network_goodput_ttlb.csv` | Full network-model grid: link × scenario × loss × data size × suite. |
| `entropy_budget_odra5.csv` | 3Q/4Q/5Q budget for L3 and L5: sessions, rekeys, protected volume and KLR at 64 MB, 256 MB and 1 GB rekeying. |
| `tables_latex.tex` | 8 `booktabs` tables with Polish number formatting (`tab:h1_elementarne`, `tab:h1_handshake`, `tab:h1_narzut_eqrng`, `tab:h1_dataplane`, `tab:h1_smartgrid`, `tab:h1_tcp`, `tab:h1_ttlb`, `tab:h1_budzet`). Include with `\input{tables_latex}`. |
| `fig1_cpu_handshake_comparison.png` | Median handshake by phase with p95 whiskers, and sessions per second. |
| `fig2_ttlb_amortization.png` | TTLB against data size and overhead relative to A2. |
| `fig3_dataplane_rekeying_and_ot.png` | (a) AES-256-GCM throughput with rekeying vs OTP, (b) 160 B frame latency against the 3 ms limit (IEC 61850). |
| `fig4_entropy_leverage_odra5.png` | Data volume protected by one 3Q/4Q/5Q series: OTP vs Hybrid 1. |

## 4. Requirements and installation

| Component | Version used in the thesis |
|---|---|
| OS | Windows 11 x64 (10.0.26300) |
| CPU | Intel Core Ultra 5 335 (AES-NI, VAES, SHA-NI) |
| Python | 3.14.9 (Miniconda); ≥ 3.10 required |
| liboqs (native DLL) | 0.16.0 |
| liboqs-python | 0.16.0.2 |
| cryptography (OpenSSL 3.5.9, ML-KEM/ML-DSA) | 50.0.0 |
| numpy / scipy / matplotlib | 2.5.4 / 1.18.1 / 3.11.2 |

```powershell
python -m pip install cryptography numpy scipy matplotlib liboqs-python==0.16.0.2
```

The `OQS_INSTALL_PATH` variable points to liboqs (default `%USERPROFILE%\_oqs`). The package does **not** use pure-Python PQC implementations: if the native liboqs or one of the required algorithms is missing, the run stops.

### Building liboqs (Windows)

You need Visual Studio 2022 or Build Tools with the "Desktop development with C++" workload. In **"x64 Native Tools Command Prompt for VS 2022"**:

```bat
cd %USERPROFILE%\_oqs_src
curl -L -o liboqs.zip https://github.com/open-quantum-safe/liboqs/archive/refs/tags/0.16.0.zip
tar -xf liboqs.zip
cmake -S liboqs-0.16.0 -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON ^
      -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF -DOQS_DIST_BUILD=ON ^
      "-DOQS_MINIMAL_BUILD=KEM_ml_kem_768;KEM_ml_kem_1024;SIG_ml_dsa_65;SIG_ml_dsa_87" ^
      -DCMAKE_INSTALL_PREFIX=%USERPROFILE%\_oqs
cmake --build build
cmake --install build
```

If Smart App Control blocks a pip-installed `cmake.exe`, use the CMake shipped with Visual Studio.

## 5. Running

From the project folder:

```powershell
python run_hybrid1.py                 # full benchmarks (about 2 min)
python run_hybrid1.py --quick         # quick smoke test of the whole pipeline (10–20 s)
python run_hybrid1.py --report-only   # no benchmarks: rebuild CSV, LaTeX and PNG from results.json
```

| Flag | Default | Meaning |
|---|---|---|
| `--data-dir` | `Data` | folder with the EQRNG files |
| `--out` | `hybrid1_results` | output folder |
| `--n` | 1000 | measured iterations |
| `--warmup` | 50 | warm-up iterations |
| `--n-rsa-keygen` | 100 | RSA KeyGen iterations |
| `--dataplane-mb` | 256 | data-plane stream size [MB] |
| `--reps` | 5 | data-plane repetitions (median reported) |
| `--quick` | – | small N, 16 MB stream, rekeying every 4 MB / 1 MB |
| `--no-pin` | – | do not pin the process to a P core |
| `--report-only` | – | export only, from an existing `results.json` |

With `--quick`, use a separate folder so the full results are not overwritten: `python run_hybrid1.py --quick --out hybrid1_results_quick`.

**VS Code:** open the project folder, pick the interpreter that has `liboqs-python` installed, and use one of the three configurations in `.vscode/launch.json` (full, quick, report-only).

> **Do not run thesis benchmarks under the debugger** (F5): `debugpy` inflates the timings. Use *Run Without Debugging* (Ctrl+F5) or a plain terminal.

**Recommendations:** "Best performance" power plan, charger plugged in, browsers closed, OneDrive sync paused, one run at a time. The script pins itself to a P core, raises its priority and disables EcoQoS.

## 6. Methodology

**Correctness.** `verify_eqrng_injection()` runs before the benchmarks. If any of the **44 checks** fails, benchmarking stops. The thesis run passed 44/44. Among other things the test checks:
- the actual bytes drawn from the pool (ML-KEM KeyGen 64 B, Encaps 32 B; ML-DSA KeyGen 32 B, Sign 32 B);
- determinism after `reset()` (the same pool slice gives bit-identical keys and signatures) and different results after shifting the offset;
- agreement with OpenSSL: keys rebuilt in OpenSSL from the same EQRNG seed are identical, and OpenSSL verifies liboqs signatures;
- ML-KEM implicit rejection of a modified ciphertext (FIPS 203), ML-DSA.Verify rejecting a modified message or signature, AES-256-GCM rejecting a modified ciphertext, tag or AAD;
- a deterministic nonce with no entropy draw, OTP correctness, *fail-closed* behaviour on pool exhaustion and restoration of the system RNG.

This rules out any hidden use of the system RNG in the D suites.

**CPU benchmarks.** The process is pinned to one performance core at high priority, and timing uses `perf_counter_ns` with GC disabled. Each set is measured 1000 times after 50 warm-up runs (100 for RSA KeyGen, 3000–10,000 for Smart Grid frames). Session time is the median; sessions per second is the inverse of the mean.

**Network model** (`network_model.py`):
- MTU 1500 B, MSS 1460 B, 40 B of TCP/IP headers per segment;
- TCP initial window 10 × MSS = 14,600 B; a server flight larger than that adds +1 RTT;
- probability of retransmitting a message of *N* segments at loss *p*: 1 − (1 − *p*)<sup>*N*</sup>, handshake penalty P<sub>loss</sub> × RTO<sub>min</sub> (200 ms);
- data phase: request and response (1 RTT), TCP slow start from the initial window up to the BDP, 16 KB TLS records (+22 B);
- **Scenario I**: certificate cached at the node (40 B reference, RFC 7924); only KEM shares and the session signature are sent;
- **Scenario II**: private critical-communications PKI, full leaf + intermediate chain, i.e. 2 public keys and 3 signatures in total;
- links: 1 Mb/s (RTT 20 ms), 100 Mb/s (RTT 10 ms), 1 Gb/s (RTT 2 ms), 10 Gb/s (RTT 1 ms); 8 data sizes from 250 B to 100 MB; loss rates 0, 1, 3, 5 and 10%.

**Units:** data and pool sizes use binary prefixes (1 KB = 1024 B, 1 MB = 1024² B, 1 GB = 1024³ B, 1 TB = 1024⁴ B); throughputs use decimal prefixes (1 Mb/s = 10⁶ bit/s, 1 Gb/s = 10⁹ bit/s).

## 7. Results

Run of 8 December 2026, full mode, 105 s.

### 7.1. Session setup time (CPU, one core)

![Handshake time](hybrid1_results/fig1_cpu_handshake_comparison.png)

| Suite | KEM [µs] | Signature [µs] | HKDF+AEAD [µs] | Median [ms] | p99 [ms] | Sessions/s |
|---|---:|---:|---:|---:|---:|---:|
| A1 X25519 + RSA-3072 | 96.6 | 1,461.5 | 31.4 | 1.59 | 2.28 | 602 |
| A2 P-256 + ECDSA | 147.7 | 84.4 | 30.0 | 0.26 | 0.43 | 3,646 |
| A3 P-521 + RSA-4096 | 4,672.3 | 3,821.8 | 44.7 | 8.67 | 10.54 | 114 |
| B X25519MLKEM768 + ML-DSA-65 | 194.1 | 289.2 | 32.7 | 0.52 | 1.23 | 1,734 |
| C1 ML-KEM-768 + ML-DSA-65 | 91.8 | 287.1 | 30.4 | 0.42 | 1.06 | 2,148 |
| C2 ML-KEM-1024 + ML-DSA-87 | 131.9 | 393.4 | 31.6 | 0.56 | 1.34 | 1,602 |
| **D1 Hybrid 1 – L3** | 96.1 | 291.1 | 31.6 | **0.43** | 1.03 | **2,091** |
| **D2 Hybrid 1 – L5** | 135.3 | 386.1 | 32.0 | **0.56** | 1.25 | **1,614** |
| **D3 Hybrid 1 + X25519** | 199.9 | 288.9 | 33.6 | **0.53** | 1.20 | **1,692** |
| C1-OSSL | 213.8 | 573.0 | 31.5 | 0.82 | 2.45 | 1,039 |
| C2-OSSL | 299.1 | 713.0 | 32.1 | 1.05 | 2.72 | 841 |

- D1 sets up a session **3.7× faster** than A1, and D2 is **15.5× faster** than A3.
- Only A2 is faster, and like every A suite it is vulnerable to Shor's algorithm.
- liboqs runs almost **2× faster** than the PQC implementation in OpenSSL 3.5.9.

**Overhead of the Odra 5 entropy source alone:**

| Comparison | Variant [µs] | Reference [µs] | Δ [µs] | Δ [%] |
|---|---:|---:|---:|---:|
| D1 vs C1 (L3) | 426.3 | 416.6 | 9.7 | 2.33 |
| D2 vs C2 (L5) | 560.6 | 560.2 | 0.4 | 0.06 |
| D3 vs B | 528.2 | 524.8 | 3.5 | 0.67 |
| C1-CB vs C1 (callback only) | 412.4 | 416.6 | −4.2 | −1.00 |
| D1 vs C1-CB (pool vs `os.urandom`, both via callback) | 426.3 | 412.4 | 13.8 | 3.36 |

Swapping the RNG for the Odra 5 buffer adds no measurable CPU load: differences of a few µs are within measurement spread.

### 7.2. Effective network throughput and amortisation of the PQC overhead

![Amortisation](hybrid1_results/fig2_ttlb_amortization.png)

**1 Gb/s link, RTT 2 ms, no loss; values for Scenario I / II:**

| Suite | Handshake | 1 KB [Mb/s] | 1 MB [Mb/s] | 100 MB [Mb/s] | 100 MB time increase vs A2 |
|---|---|---|---|---|---|
| A2 P-256 + ECDSA | 0.7 / 1.8 KB | 1.30 / 1.28 | 396.0 / 393.5 | 958.1 / 957.9 | 0.00% / 0.00% |
| A1 X25519 + RSA-3072 | 0.9 / 3.3 KB | 1.08 / 1.06 | 372.6 / 370.7 | 956.6 / 956.5 | +0.15% / +0.15% |
| A3 P-521 + RSA-4096 | 1.2 / 4.1 KB | 0.56 / 0.55 | 283.5 / 281.8 | 949.0 / 948.8 | +0.96% / +0.96% |
| **D1 Hybrid 1 – L3** | 5.9 / 17.1 KB | 1.26 / 0.94 | 392.2 / 355.1 | 957.9 / 955.4 | +0.02% / +0.26% |
| **D2 Hybrid 1 – L5** | 8.0 / 23.1 KB | 1.23 / 0.91 | 389.5 / 351.0 | 957.7 / 955.1 | +0.04% / +0.29% |
| **D3 Hybrid 1 + X25519** | 6.0 / 17.1 KB | 1.24 / 0.93 | 390.4 / 353.5 | 957.8 / 955.3 | +0.04% / +0.28% |

**100 MB transfer-time increase over A2 on every link (Scenario II, no loss):**

| Link | A1 | A3 | D1 | D2 | D3 |
|---|---:|---:|---:|---:|---:|
| 1 Mb/s (RTT 20 ms) | 0.00% | 0.00% | 0.02% | 0.02% | 0.02% |
| 100 Mb/s (RTT 10 ms) | 0.02% | 0.10% | 0.13% | 0.14% | 0.13% |
| 1 Gb/s (RTT 2 ms) | 0.15% | 0.96% | 0.26% | 0.29% | 0.28% |
| 10 Gb/s (RTT 1 ms) | 1.36% | 8.86% | 1.25% | 1.49% | 1.36% |

**Handshake segmentation and retransmissions:**

| Suite | Scen. | Size | Segments | > TCP window | +RTT | P(retransmission) at 5% loss |
|---|:---:|---:|---:|:---:|---:|---:|
| A2 | I / II | 674 / 1,862 B | 3 / 4 | no / no | 0 / 0 | 14.3% / 18.5% |
| A1 | I / II | 921 / 3,397 B | 3 / 5 | no / no | 0 / 0 | 14.3% / 22.6% |
| D1 | I / II | 6,054 / 17,484 B | 6 / 13 | no / yes | 0 / 1 | 26.5% / 48.7% |
| D2 | I / II | 8,236 / 23,604 B | 8 / 18 | no / yes | 0 / 1 | 33.7% / 60.3% |

- In Scenario II the Hybrid 1 handshake exceeds the TCP initial window and adds +1 RTT. For a short 1 KB transfer the D1 transfer time grows over A2 by **36%** (1 Gb/s) and **173.6%** (1 Mb/s).
- Cached certificates (Scenario I) shrink the handshake to 5.9–8.0 KB and remove the extra RTT, so even at 1 KB D1 (1.26 Mb/s) beats A1 (1.08 Mb/s).
- **Amortisation:** at 100 MB on the 1 Gb/s link the throughput drop is **≤ 0.3%** (Scenario II) and **0.02–0.04%** (Scenario I). On the 1 Mb/s link the D1 increase in Scenario II falls to 1.70% at 1 MB and 0.02% at 100 MB. On the 10 Gb/s link Hybrid 1 at 100 MB is on par with A1 and clearly better than A3.

### 7.3. Stream encryption and rekeying

![Data plane](hybrid1_results/fig3_dataplane_rekeying_and_ot.png)

256 MB stream in 16 KB records, one core, median of 5 repetitions:

| KEM | Rekey | Rekeys | Entropy | Throughput |
|---|---|---:|---:|---:|
| – | none | 0 | 0 B | **49.03 Gb/s** |
| ML-KEM-768 | every 64 MB | 3 | 288 B | **47.11 Gb/s** |
| ML-KEM-768 | every 16 MB | 15 | 1,440 B | 44.67 Gb/s |
| ML-KEM-768 | every 1 MB | 255 | 24,480 B | 28.88 Gb/s |
| ML-KEM-1024 | every 64 MB | 3 | 288 B | **47.22 Gb/s** |
| ML-KEM-1024 | every 16 MB | 15 | 1,440 B | 45.19 Gb/s |
| ML-KEM-1024 | every 1 MB | 255 | 24,480 B | 24.34 Gb/s |
| OTP (E) | whole 5Q pool | – | 214,464 B | 22.02 Gb/s |

- Rekeying every 64 MB lowers throughput by about 4% (an upper estimate). The three key exchanges themselves take 0.28 ms (L3) and 0.39 ms (L5), i.e. **under 1% of the encryption time**. The rest is benchmark-loop overhead and measurement spread.
- Even with rekeying every 1 MB a single core runs at least 2.4× the speed of a 10 Gb/s link and is faster than OTP in this implementation (NumPy XOR).

### 7.4. Smart Grid (160 B frame, IEC 61850, 3 ms limit)

| Method | Median | p99 | p99 / limit | Frame | 5Q pool exhausted at 1 kHz |
|---|---:|---:|---:|---:|---:|
| AES-256-GCM, encrypt + tag (session key) | 0.90 µs | 1.00 µs | 0.03% | 176 B | never (no entropy) |
| AES-256-GCM, sender + receiver | 1.70 µs | 1.90 µs | 0.06% | 176 B | never (no entropy) |
| ML-DSA-65 Sign + Verify per frame | 285.8 µs | 959.8 µs | 32.0% | 3,469 B | 6.70 s |
| ML-KEM-768 + ML-DSA-65 + AES per frame | 397.5 µs | 1,146.6 µs | 38.2% | 5,757 B | 1.68 s |

The session mode of Hybrid 1 meets the requirement with a huge margin. Per-frame PQC also fits the time limit, but it exceeds the 1500 B Ethernet frame limit and drains the pool quickly.

### 7.5. Odra 5 entropy budget

![Key leverage](hybrid1_results/fig4_entropy_leverage_odra5.png)

| Pool | Entropy | Full sessions | PFS rekeys (96 B) | Static-key rekeys (32 B) | Traffic, 64 MB rekey | Traffic, 1 GB rekey | OTP |
|---|---:|---:|---:|---:|---:|---:|---:|
| 3Q | 75,744 B | 591 | 789 | 2,367 | 49.31 GB | 789.00 GB | 73.97 KB |
| 4Q | 146,880 B | 1,147 | 1,530 | 4,590 | 95.62 GB | 1.49 TB | 143.44 KB |
| 5Q | 214,464 B | 1,675 | 2,234 | 6,702 | 139.62 GB | **2.18 TB** | 209.44 KB |

- Odra 5 produces entropy at a few kilobits per second. A direct OTP would use up the whole 5Q pool in **under 2 ms** of transmission on a 1 Gb/s link.
- Rekeying every 1 GB is more than 300× below the TLS 1.3 limit for a single AES-256-GCM key (2<sup>24.5</sup> records, about 362 GB).
- **Key leverage ratio: 11,184,811 : 1** compared with OTP, the same for L3 and L5.
- Going from 3 to 5 qubits increases the protected traffic by 183.1%.

### 7.6. Summary

| Metric | Hybrid 1 result |
|---|---|
| Network throughput drop, 100 MB, 1 Gb/s | ≤ 0.3% (Scen. II), 0.02–0.04% (Scen. I) |
| Encryption throughput drop, rekey every 64 MB | about 4% (key exchange itself: under 1% of the time) |
| Full session time (one core) | 0.43 ms (L3), 0.56 ms (L5) |
| Overhead of the Odra 5 entropy source | ≤ 2.3% (within measurement spread) |
| Smart Grid frame, session mode | p99 = 1.90 µs (0.06% of the limit) |
| Traffic protected by one 5Q series | 2.18 TB |
| Key leverage vs OTP | 11,184,811 : 1 |

## 8. Limitations

- Key exchange runs over a classical channel, so it **cannot detect passive eavesdropping** on the fibre. Hybrid 2 (QKD + AES-256, chapter 7.4) addresses this gap.
- The entropy pool is finite and single-use. Refilling it needs a new measurement series on Odra 5.
- Network throughput comes from an analytical model fed with measured times and sizes, not from a measurement on a physical network.
- liboqs 0.16.0 enables AVX2 paths for ML-KEM/ML-DSA only on Linux and macOS. On Windows the portable C code (MSVC) is measured, so PQC times are a conservative upper estimate. Suites C1-OSSL and C2-OSSL serve as the backend control.
- Measurements were taken on one core of one computer. Absolute values depend on the hardware; the conclusions rest on relative comparisons.
