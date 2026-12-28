# edr-agent

Agentul care rulează pe endpoint și decide **ce anume merită să părăsească
mașina**.

Un EDR obișnuit are de ales între două extreme: urcă fișierele pe server, cu
tot ce conțin, sau trimite doar amprente și nu vede nimic din ce nu cunoaște
deja. Proiectul acesta propune o cale la mijloc, **divulgarea progresivă**:
endpoint-ul trimite întâi amprenta, iar serverul cere mai mult despre un fișier
doar când nu poate decide și doar cât îi trebuie ca să ajungă la verdictul pe
care l-ar da analizând fișierul întreg.

Repo-ul conține agentul pentru Windows. Serverul care primește datele, ține
memoria parcului și decide e în
[edr-server](https://github.com/ZiGabiZi/edr-server). Regulile comune sunt în
[contracts/](contracts/), identice în ambele repo-uri și verificate automat.

Lucrare de licență.

---

## Treptele divulgării

| Treaptă | Ce pleacă de pe endpoint | Ce poate decide serverul | Stadiu |
|---|---|---|---|
| T0 | amprenta SHA-256 și metadatele, niciun octet de conținut | reputația amprentei, memoria parcului, un verdict deja obținut | implementată și măsurată |
| T1 | o descriere structurală de cel mult 128 B, fără niciun șir din fișier | indicatorii structurali | implementată și probată cap la cap, local și pe laborator; nemăsurată încă pe parc |
| T2 | regiuni ale fișierului, cerute după nume | indicatorii pe regiunile primite | scoasă din scara implicită: la [testul offline](https://github.com/ZiGabiZi/edr-server/blob/main/measurements/putere-1-rezultate.md) a costat mai mult decât a economisit |
| T3 | fișierul întreg, cu amprenta verificată de server | verdictul complet | proiectată |

Regulile complete, inclusiv motorul de analiză, mașina de stări pe amprentă și
canalul de escaladare, sunt în [contracts/PROTOCOL.md](contracts/PROTOCOL.md).
Felul în care se măsoară costul fiecărei trepte e în
[contracts/METRICS.md](contracts/METRICS.md).

---

## Ce face agentul

- **Observă directoarele configurate** și calculează amprenta fiecărui fișier
  abia după ce a încetat să se schimbe, cu verificare înainte și după citire.
  O amprentă descrie întotdeauna un fișier finit.
- **Livrează cu garanție *at-least-once*.** Evenimentele stau într-o coadă
  SQLite pe disc până când serverul le confirmă; supraviețuiesc unei căderi de
  rețea, de server sau de agent.
- **Se autentifică cu o cheie proprie**, emisă de server la înrolare, iar
  identitatea mașinii se derivă o dată și se îngheață local.
- **Spune dacă supravegherea e întreagă.** Heartbeat-ul raportează starea
  observer-ului, a firelor și a fiecărui director.
- **Își contabilizează octeții pe fir**, ca serverul să verifice cifra de
  divulgare, nu s-o estimeze.
- **Declară treapta** la care s-a oprit fiecare eveniment și câți octeți de
  conținut a trimis.
- **Ține minte ce fișiere a raportat**, șapte zile, ca serverul să nu poată cere
  mai târziu dovezi despre altceva.
- **Răspunde la cererile T1 ale serverului**: verifică dacă are voie, recitește
  fișierul și îi calculează descrierea ([`pdp/`](pdp/)), cu același cod pe care îl
  are și serverul.

---

## Ce s-a demonstrat

| Rezultat | Cum |
|---|---|
| **De ~567 de ori mai puțini octeți decât urcarea fișierelor.** 444 de fișiere sintetice, 143,1 MiB, au produs 264 KB pe fir. | prima măsurare a liniei de bază, calculată de edr-server[^baza] |
| **Pe un parc de cinci endpoint-uri, fiecare cifră prezisă dinainte a ieșit exact.** Un corpus de 1494 de fișiere, eliberat pe rând pe cinci mașini Windows clonate: 5784 de evenimente, câte unul pe fiecare plasare, fără nicio dublură și cu toate amprentele calculate. | măsurătoare cu predicțiile pre-înregistrate înainte de rulare |
| **Memoria parcului reduce escaladările de zeci de ori.** Primul endpoint ar fi escaladat 535 de fișiere. Fiecare dintre următoarele, cu aproape același conținut, doar 10–16, pentru că parcul le văzuse deja. | aceeași măsurătoare |
| **Costul T0 nu crește odată cu parcul.** Octeții pe fir ai fiecărui endpoint diferă de ai primului cu cel mult 0,38%. | aceeași măsurătoare |
| **watchdog n-a pierdut niciun eveniment în rafala măsurată.** 10.000 din 10.000, la 1577 de scrieri pe secundă. Limita e descrisă la „Ce urmează”. | măsurătoare dedicată |
| **Debitul de amprentare a crescut de la ~10 la ~170 de fișiere pe secundă**, după eliminarea unui plafon intern găsit prin măsurare. | aceeași măsurătoare |
| **Metadatele trimise au scăzut cu 11%** prin scoaterea unui câmp care nu aducea informație nouă și ocupa 16,7% din payload-ul unui eveniment. | măsurarea liniei de bază |
| **Descrierea T1 iese identică pe Windows și pe Linux**, inclusiv semnătura Authenticode a lui `kernel32.dll`. | vectorii de referință și testele `pdp/`, rulate pe Windows (Python 3.14) și pe Linux (Python 3.12, OpenSSL 3.0.13) |
| **Cititorul de `msi` dă aceleași rezultate ca biblioteca Microsoft.** Pe 36 de instalatoare reale, tipurile acțiunilor personalizate au ieșit identice cu cele din `msilib`. | comparație directă pe o mașină Windows |

[^baza]: Cifra e a definiției metricii de atunci. Între timp numărătorul se
    măsoară pe fir, iar numitorul include și plicul; linia de bază n-a fost
    recalculată cu definiția nouă.

---

## Arhitectura agentului

Agentul e, în esență, o conductă cu trei etaje de fire, plus livrarea. Fiecare
etaj există ca să protejeze garanția etajului dinaintea lui de latența etajului
de după.

```
   scriere pe disc
        │
        ▼
   [ watchdog ]          fir observer, timp constant
        │                 nu face nimic costisitor: doar înregistrează
        ▼
   [ settle tracker ]    coalescează zeci de evenimente într-unul singur
        │                 eliberează după o perioadă de liniște, cu plafon dur
        ▼
   [ file hasher ]       fir propriu, poate dura
        │                 stat → SHA-256 → re-stat; dacă s-a schimbat, reia
        ▼
   [ event spool ]       coadă SQLite pe disc
        │                 evenimentul e al ei până când serverul confirmă
        ▼
   [ dispatcher ]        fir propriu, cu backoff exponențial
        │
        ▼
     serverul
```

### De ce fiecare etaj

**Watchdog nu poate aștepta.** Firul care primește notificările de la sistemul
de operare trebuie să rămână liber; dacă ar calcula amprente acolo, ar pierde
notificări sub rafală.

**Un fișier scris în bucăți produce zeci de evenimente.** Tracker-ul le
coalescează: un fișier, un eveniment. Are plafon dur, altfel un fișier care se
schimbă la nesfârșit (un log) n-ar fi raportat niciodată: orice mecanism de
suprimare fără termen limită poate suprima pentru totdeauna.

**Amprenta trebuie să descrie un fișier finit.** Hasher-ul verifică fișierul
înainte *și* după citire. Dacă s-a schimbat între timp, îl reintroduce în
așteptare; după un plafon de reintroduceri îl raportează `unstable`, fără
amprentă. Un SHA-256 al unei stări intermediare, care n-a existat niciodată ca
fișier finit, e mai rău decât niciun hash: serverul l-ar căuta în reputație,
ar primi „necunoscut" și ar escalada zgomot — sau, mai rău, ar rata un fișier
malițios cunoscut.

**Coada e pe disc, nu în memorie.** Un eveniment se șterge doar după confirmarea
serverului. Server căzut, rețea picată, agent oprit brusc: evenimentele așteaptă
și pleacă singure la reconectare.

### Ce mai pleacă, în afară de evenimente

**Heartbeat-ul spune dacă endpoint-ul chiar e supravegheat.** La fiecare
heartbeat agentul verifică observer-ul, firele conductei și fiecare director
configurat, și trimite câmpul `monitoring`: `active`, `partial` (o parte din
directoare lipsește sau Windows a aruncat notificări necitite),
`spool_unavailable`, `monitor_unavailable` sau `stopped`.
Un director șters și recreat e pus singur înapoi sub observer, iar starea revine
la `active` fără repornire. Fără câmpul ăsta, un agent viu cu conducta oprită ar
arăta exact ca unul liniștit.

**Antetele de fir.** Fiecare cerere poartă `X-Agent-Wire-Attempted-Bytes`,
`X-Agent-Wire-Delivered-Bytes` și `X-Agent-Instance-Id`: câți octeți a predat
agentul transportului și pentru câți a primit răspuns, de la pornirea procesului.
Serverul le compară cu ce a primit el, ca cifra de divulgare să fie măsurată,
nu estimată (`contracts/METRICS.md` §7).

**Treapta de divulgare.** Fiecare eveniment de fișier poartă blocul
`disclosure`, cu treapta la care s-a oprit și octeții de conținut trimiși. La un
eveniment treapta e mereu `T0`, iar octeții de conținut, zero: descrierea T1 pleacă
separat, doar la cerere.

**Răspunsurile la cererile de dovezi.** Pleacă la `/api/disclosures`, pe același fir
cu evenimentele și înaintea lor, fiindcă o cerere expiră. Stau pe disc, ca
evenimentele, până le primește serverul. Fiecare rută își așteaptă singură
reîncercarea, deci o defecțiune la una nu o ține pe loc pe cealaltă.

Răspunsul serverului la un eveniment poartă dispoziția de reputație, prevalența
conținutului în parc și `next_action`. Agentul îl folosește doar pe ultimul: la
`request_pending` trimite imediat un heartbeat, ca să ia cererea care îl așteaptă.

---

## Proprietățile care contează pe un endpoint

Un agent EDR nu rulează într-un centru de date. Rulează pe laptopul cuiva, care
se deconectează, se reinstalează, se redenumește și se oprește la mijlocul unei
scrieri. Trei reguli decurg din asta și explică multe alegeri din cod.

### Nu pierde dovezi, niciodată, din nicio cauză

Criteriul de eliminare a unui eveniment din coadă este „**proprietate a
mesajului**", nu „cod HTTP de eroare".

`422` înseamnă că payload-ul e stricat: nu va deveni valid dacă îl mai trimiți o
dată, deci se elimină. `401` înseamnă „nu te cunosc **acum**": o proprietate a
relației cu serverul, care poate fi falsă peste zece minute, din cauze fără
legătură cu evenimentul.

Tratate la fel, cinci minute de cheie greșită ar fi șters ireversibil toată
coada. Consecința de securitate e mai directă: dacă spargerea autentificării ar
goli coada, „strică cheia" ar deveni o metodă prin care dovezile dispar singure.

`401`, `403` și `409` au deci excepții proprii, niciuna descinzând din
`FatalTransportError`. Regula e fixată printr-un test pe **ierarhia de
excepții**, pentru că exact ierarhia e ce citește dispatcher-ul, iar un test de
flux ar putea rămâne verde după o refactorizare care o rupe.

### Nu tăcea

Nicio eroare de credențiale nu oprește procesul. Conflict de nume, cheie
revocată, secret lipsă: toate produc reîncercare cu alarmă escaladată, nu oprire.

Excepția e un `config.json` greșit, care oprește pornirea, cu motivul în jurnal:
agentul nu poate ghici ce directoare să supravegheze sau câtă divulgare e permisă.

Motivul e operațional: o mașină care dispare din consolă nu se distinge de una
oprită sau compromisă. Pentru un EDR, tăcerea totală e cel mai prost simptom
posibil.

### Alarma escaladează pe timp scurs, nu pe încercări

Treizeci de secunde de refuz înseamnă o rotație de cheie prinsă la mijloc, care
se repară singură. Treizeci de minute înseamnă ceva ce nu se repară fără om, iar
mașina e nemonitorizată în tot acest timp. Amândouă arată identic la nivel de
cerere.

Escaladarea nu se poate face pe numărul de încercări, pentru că ele sunt rărite
de backoff exponențial: contorul descrie retry-urile, nu durata. Ceasul folosit
e monoton, ca o corecție NTP să nu declanșeze sau să amâne o alarmă.

---

## `pdp/`: un fișier descris în cel mult 128 de octeți

Când amprenta nu ajunge, serverul cere treapta T1: o descriere
structurală a fișierului, fără niciun șir din el. `pdp/` o calculează.

```python
import pdp

vector = pdp.extract_vector(data, pdp.extension_from_path(path))   # bytes, cel mult 128
pdp.decode_vector(vector)                                           # T1Vector, citit strict
```

Pachetul e comun cu [edr-server](https://github.com/ZiGabiZi/edr-server),
identic fișier cu fișier: agentul calculează vectorul la T1, serverul îl reface
la T3 din fișierul întreg, iar gazda calculează din el verdictul de referință
(oracolul). Trei exemplare care ar diferi ar da trei verdicte, deci un test din
fiecare repo îl compară cu celălalt.

`pdp/` descrie, nu judecă: n-are ponderi, praguri de verdict sau reguli YARA.
Acelea stau în motorul de pe server. Vectorul duce măsura brută (entropia
maximă a secțiunilor, numărul de importuri, cea mai lungă linie), iar pragul
care o face indicator stă în motor. Importul lui `pdp` nu aduce `yara`, pe care
agentul nu-l are.

| Familia | Se recunoaște după | Ce duce blocul ei |
|---|---|---|
| PE | `MZ`, apoi `PE\0\0` | entropia secțiunilor; secțiune scriibilă și executabilă, punct de intrare anormal, nume de packer; regulile încălcate ale antetului; importurile de injectare, anti-depanare și încărcare dinamică; overlay-ul; semnătura Authenticode |
| script (`ps1 bat cmd vbs js hta wsf py`) | extensie | aparițiile pe cinci clase de tokeni (descărcare, execuție dinamică, codare, coduri de caractere, evaziune), densitatea caracterului de evadare, cea mai lungă linie |
| `lnk` | antetul și CLSID-ul formatului | dacă ținta e un interpretor din LOLBAS, lungimea argumentelor și cea mai lungă umplutură albă (CVE-2025-9491) |
| `html` | extensie | etichetele, trimiterile externe, semnele de contrabandă, cel mai lung bloc base64 |
| `msi` | containerul OLE cu CLSID-ul Windows Installer | tipurile acțiunilor personalizate, PE-urile încorporate, semnătura |
| arhivă zip (și `jar`, `msix`, `docx` …) | `PK` | intrări criptate, arhive imbricate, executabile după nume |

Toate au în față aceeași parte generală: entropia, proporția de octeți nuli și
tipăribili și histograma octeților în 16 clase. Câmpurile exacte, cu domeniul
fiecăruia, sunt în [pdp/schema.py](pdp/schema.py).

### De ce așa

**Aceiași octeți pe Windows și pe Linux.** Agentul rulează Python 3.14 pe
Windows, serverul 3.12 pe Linux. Un octet diferit ar însemna că verdictul de la
T1 nu mai e cel pe care serverul îl recalculează la T3. De aceea:

- entropia se calculează numai cu întregi: `math.log2` cheamă biblioteca C a
  sistemului, iar MSVC și glibc pot diferi în ultima zecimală;
- expresiile regulate folosesc `re.ASCII`, pentru că tabelele Unicode diferă
  între 3.12 și 3.14;
- semnătura se verifică cu `signify` și o listă de certificate înghețată
  (`mscerts`), la o dată de referință fixă și fără nicio cerere de rețea.
  API-ul Windows ar depinde de magazinul de certificate al mașinii și nu
  există pe Linux;
- bibliotecile sunt fixate la versiunea exactă, aceleași pe server.

**Vectorul e o afirmație a agentului.** Doar dovada T3 e verificată de server.
De aceea `decode_vector` respinge orice octet pe care extractorul cinstit nu
l-ar putea produce: o entropie peste 8 biți, un cod de semnătură necunoscut, un
bit nedefinit.

**Un fișier stricat e o descriere, nu o eroare.** O structură care nu se poate
citi devine un steag în antetul vectorului, cu blocul numai zerouri; una tăiată
se descrie cu ce s-a putut citi.

---

## Răspunsul la o cerere T1

Serverul poate cere descrierea unui fișier la mult timp după ce a fost raportat.
Între timp fișierul poate fi șters, schimbat sau blocat, iar cererea însăși poate fi
greșită. Agentul verifică pe rând și se oprește la prima problemă:

| Verificarea | Dacă nu trece |
|---|---|
| cererea are forma corectă | niciun răspuns: nici identificatorul ei nu e de încredere |
| agentul știe s-o servească | `unsupported` |
| chiar el a raportat fișierul, cu amprenta cerută | `refused_unknown` |
| `disclosure_max_tier` îi dă voie | `refused_policy` |
| fișierul mai e la locul lui și se poate citi | `content_gone` sau `content_unreadable` |
| conținutul e tot cel raportat | `content_changed` |
| calculul se termină cu bine | `agent_error` |

Abia apoi răspunde `ok`, cu vectorul și cu versiunea extractorului. Orice alt rezultat
pleacă fără nimic din fișier. Regulile întregi sunt în
[contracts/PROTOCOL.md](contracts/PROTOCOL.md) §6.3.

**Serverul nu poate cere orice fișier.** O cerere numește evenimentul și amprenta, nu
o cale. Agentul le caută în tabela lui de fișiere raportate, deci un server compromis
nu poate cere documente pe care agentul nu le-a raportat niciodată.

**Amprenta și vectorul ies din aceiași octeți.** Fișierul se citește o singură dată.
Citit de două ori, s-ar putea schimba între citiri, iar vectorul ar descrie alt fișier.

**Calculul rulează în alt proces.** Fișierul poate fi făcut anume ca să blocheze sau să
umple memoria. Procesul are cel mult 512 MiB și 30 de secunde, o prioritate mai mică și
moare odată cu agentul; dacă trece de o limită, agentul răspunde `agent_error` și merge
mai departe. Rulează un singur calcul odată.

**Un fișier blocat nu le ține pe loc pe celelalte.** Se încearcă de trei ori, la câte o
secundă, iar între încercări sunt servite alte cereri.

**Cât costă.** Măsurat pe o mașină virtuală cu două procesoare și 2 GiB de memorie, cu
fișiere construite pentru probă:

| Fișier de 200 MiB | Timp | Memorie |
|---|---|---|
| `msi` | 9,7 s | 229 MiB |
| `zip` | 9,7 s | 229 MiB |
| PE | 11,2 s | 429 MiB |
| `html` | 41 s, peste termen | 429 MiB |

Scripturile costă cel mai mult: unul de 20 MiB a durat 20 s, deci pe o asemenea mașină
cele de peste circa 30 MiB ar primi `agent_error`. Treizeci de fișiere luate din
Windows, cel mai mare de 48,4 MiB, au durat fiecare sub 4 secunde. Amprentarea, coada și heartbeat-ul nu au fost încetinite
măsurabil. Se poate repeta cu `tools/masoara_t1.py` și `tools/masoara_impact_t1.py`.

**O oprire nu pierde cererea.** Dacă agentul e oprit în mijlocul calculului, serverul
i-o trimite din nou la repornire. Un răspuns deja calculat pleacă de pe disc, fără alt
calcul.

---

## Rulare

```bash
python -m venv .venv && .venv\Scripts\activate && pip install -r requirements.txt
```

Suita trece pe Python 3.14.6; pe endpoint-uri agentul se instalează cu aceeași
versiune, într-un mediu virtual. `requirements.txt` fixează versiunile exacte,
inclusiv dependențele lui `requests` și ale lui `signify`. `oscrypto` se
instalează dintr-o arhivă a unui commit de pe GitHub, verificată de pip după
amprenta ei: versiunea 1.3.0 de pe PyPI nu recunoaște OpenSSL 3.0.13 de pe
serverul Linux, iar `pdp/` trebuie să ruleze la fel pe ambele.

Configurarea nu vine gata din repo: `config.json` e ignorat de git, pentru că e
fișierul unei mașini, nu al proiectului. Se naște din șablon:

```bash
copy config.example.json config.json
```

Editează `server_url` și, dacă nu monitorizezi calea implicită,
`monitored_directories`. `agent_id` lipsește din șablon **deliberat**: absent,
e derivat din hostname plus amprenta mașinii și înghețat local, ceea ce face ca
aceeași imagine de instalare să poată fi desfășurată pe oricâte endpoint-uri.
Scris fix în șablon, a doua mașină ar revendica numele primei și ar fi respinsă
cu `409`. Pune-l doar dacă vrei un nume impus pe o mașină anume.

`disclosure_max_tier` spune până la ce treaptă are voie agentul să răspundă când
serverul cere dovezi despre un fișier: `T0` (nimic peste amprentă și metadate) sau
`T1` (și vectorul de trăsături, fără niciun octet de conținut). Șablonul scrie `T1`.
Dacă cheia lipsește, agentul folosește `T0` și scrie un avertisment, ca o
actualizare să nu extindă singură divulgarea; orice altă valoare oprește pornirea.

Pune secretul de înrolare în `enrollment_secret`, apoi:

```bash
.venv\Scripts\python.exe agent.py
```

Reglaje utile din `config.json`: `settle_quiet_seconds` (cât timp fără observații
noi înseamnă „s-a liniștit"), `hash_max_file_size_bytes` (peste cât nu se mai
citește deloc), `auth_alarm_first_seconds` și `auth_alarm_repeat_seconds`.

### Testele

794 de teste, fără rețea și fără server:

```bash
.venv\Scripts\python.exe -m unittest discover -s tests
```

Câteva teste compară contractele și `pdp/` cu clona
[edr-server](https://github.com/ZiGabiZi/edr-server) de alături, sau cu cea
indicată de `EDR_SERVER_PATH`. Fără ea se sar, iar cu `EDR_REQUIRE_PEER_REPO=1`
(sau în CI) pică. Testele lui `pdp/` folosesc doar fișiere mici construite de
`tests/pdp_fixtures/build_fixtures.py`, niciunul din malware real. Scurtătura
cu argumente umplute și scriptul minificat se construiesc în memorie, pentru că
Defender le ia drept malware.

### Ce stă pe disc

| Fișier | Conținut | Se copiază între mașini? |
|---|---|---|
| `config.example.json` | șablonul versionat, fără identitate | **da** — e artefactul livrat |
| `config.json` | configurarea mașinii, copiată din șablon | **nu** — diverge imediat |
| `enrollment_secret` | secret comun de înrolare | da, la instalare; se șterge după prima folosire |
| `agent_key` | cheia proprie, emisă de server | **nu** — stare locală, permisiuni restrânse |
| `agent_id` | identitatea, derivată o dată și înghețată | **nu** |
| `event_spool.db` | evenimentele și răspunsurile netrimise, plus tabela fișierelor raportate | **nu** |
| `agent.log` | jurnal rotativ | **nu** |

Împărțirea asta e ce face desfășurarea pe mai multe endpoint-uri posibilă dintr-o
singură imagine. Înghețarea identității nu e opțională: dacă s-ar recalcula și
componenta s-ar schimba (o redenumire de mașină), cheia emisă pentru numele vechi
ar produce `403`, iar `403` nu se repară singur niciodată. Detalii despre
credențiale: [contracts/AUTH.md](contracts/AUTH.md).

---

## Cum a fost construit și verificat

**Testele sunt garde împotriva eșecurilor tăcute, nu acoperire.** Clasa de bug
vizată e cea care nu se vede: o cheie de configurare validată pe care nimeni nu o
citește, un câmp aruncat fără urmă de serverul care îl primește, o reclasificare
de eroare care golește o coadă. De aceea multe teste verifică *traseul* unei
valori din `config.json` până la consumatorul ei, sau *ierarhia* unui tip.

**Contractele sunt verificate în ambele repo-uri.** Forma fiecărui mesaj e în
`contracts/wire-contract.json`, iar regulile în documentele din `contracts/`.
Testele fiecărui repo le compară cu exemplarul celuilalt, așa că agentul și
serverul nu pot diverge fără ca un test să pice.

**Lanțul complet e verificat cu un `Observer` real.**
`tests/test_file_pipeline_end_to_end.py` pornește watchdog pe un director
temporar și scrie fișiere reale. Toate celelalte teste presupun cum se comportă
watchdog (câte evenimente emite, în ce ordine), iar un test cu dubluri nu poate
infirma presupunerea, pentru că el *este* presupunerea.

**Măsoară, nu presupune.** Bănuiala inițială era că watchdog pierde evenimente
sub rafală. Măsurătoarea a arătat 10.000 din 10.000 livrate la 1577 de scrieri
pe secundă, iar pierderea era în întregime internă: un plafon de zece fișiere pe
secundă într-o buclă proprie, care după reparație a devenit ~170. Tot măsurarea
a arătat că cel mai scump câmp al evenimentului, `description`, nu aducea nimic
nou; scos, cu o gardă care îl împiedică să revină, a micșorat metadatele cu 11%.

**Măsurătorile pe parc au predicțiile scrise înainte de rulare.** Fiecare cifră
așteptată e fixată într-o fișă înainte de prima amprentă, iar rezultatul se
compară cu ea, nu invers.

**watchdog e fixat pe versiune, iar corecturile peste el stau într-un singur
loc.** Pe o mașină cu două procesoare, 6.0.0 închidea de două ori handle-ul unui
director șters, iar procesul cădea cu `Fatal Python error: _PySemaphore_Wakeup`.
7.1.0 repară asta, dar aduce o cursă care poate bloca oprirea la nesfârșit;
`services/watchdog_compat.py` o corectează, iar `tests/test_watchdog_compat.py`
pică la orice altă versiune, ca să fie revăzută. A doua corectură scoate din ce
cere watchdog schimbarea datei ultimului acces: citirea amprentării o producea,
iar pe parc fiecare fișier ajungea raportat de două ori, cu aceeași amprentă. O
scriere schimbă data scrierii sau mărimea, care rămân cerute, deci nu se pierde
nicio modificare de conținut. A treia privește momentul predării: watchdog preda
schimbările abia după o secundă de liniște în toată zona, deci un singur fișier
scris la fiecare 0,3 s le ascundea pe toate celelalte, cu starea `active`. Acum
se predau când sosesc, iar liniștea se judecă pe fiecare fișier, cu plafon. A
patra face vizibile două pierderi tăcute: notificările aruncate când se umple
bufferul Windows și firul cititor mort, după care agentul nu mai vedea nimic,
tot cu starea `active`. Amândouă dau acum `partial`, iar cititorul mort e
înlocuit. Pe discurile locale bufferul e de 1 MiB în loc de 64.000 de octeți. A
cincea privește numele care nu sunt UTF-16 valid, pe care Windows le permite: unul
singur oprea observarea directorului circa 9 secunde, destul ca alt fișier să treacă
nevăzut. Acum un asemenea fișier e raportat ca oricare altul.

**`pdp/` e verificat și pe fișiere reale, nu doar pe ale lui.** Cititorul de
`msi` e scris după implementarea Wine, pentru că formatul intern al tabelelor nu
e documentat public; pe 36 de instalatoare reale a dat aceleași tipuri de
acțiuni ca `msilib`. Semnătura se verifică pe `kernel32.dll`: validă, un octet
schimbat dă digest greșit, iar verificarea nu deschide nicio conexiune. Fiecare
modul a intrat în istoric separat, cu testele lui trecând singure pe o copie
curată a repo-ului.

**Comentariile explică ce s-ar strica altfel.** Multe docstring-uri conțin lanțul
de eșec concret pe care linia respectivă îl previne, nu o parafrazare a codului.

**Canalul T1 e probat cap la cap, local și pe laborator.** Întâi, serverul și agenții
reali au rulat pe același calculator, fiecare în procesul lui, cu fișiere inofensive:
de la fișierul nou la verdict, confirmarea lui de alt agent și închiderea sosirilor
următoare. Proba a cuprins fișiere șterse sau schimbate, opriri în mijlocul calculului
și agenți care nu răspund, aceștia cu termene scurtate.

Apoi, cu serverul pe un VM Linux și agentul pe două endpoint-uri Windows, cu termenele
la durata lor: rețeaua tăiată, agentul oprit brusc, serverul repornit cu o cerere
deschisă și un fișier de 170 MiB. Amândouă sunt probe funcționale, fără mostre reale.
Cât costă T1 pe tot parcul rămâne de măsurat.

**Verificare manuală pe două mașini** (server într-un VM, agent pe gazdă), cu
un plan de unsprezece scenarii: chei greșite, identități împrumutate, revocări,
restarturi de server, payload-uri invalide injectate direct în coadă.

---

## Contribuții proprii

Partea de agent a lucrării. Ce e original, față de ce e aplicare de tehnică
cunoscută:

1. **Garanția că o amprentă descrie întotdeauna un fișier finit.** Stabilizare
   cu verificare dublă și plafon de reintroduceri, iar la depășire raportare
   fără amprentă în loc de o amprentă falsă. E precondiția pe care se sprijină
   tot protocolul: dacă hash-urile pot descrie stări inexistente, prevalența
   calculată pe ele nu înseamnă nimic.

2. **Conservarea dovezilor ridicată la rang de invariantă.** Clasificarea
   erorilor după cauză, nu după familia codului HTTP, derivată explicit din
   observația că altfel un atacator ar putea folosi eșecul de autentificare ca
   mecanism de ștergere.

3. **Un agent care nu tace niciodată.** Nicio eroare de server sau de
   credențiale nu oprește colectarea locală; toate produc reîncercare cu escaladare vizibilă.

4. **Escaladare pe durată, nu pe număr de încercări**, tocmai pentru că
   backoff-ul face contorul de încercări să nu mai descrie timpul.

5. **Identitate derivată o dată și înghețată local**, ceea ce face posibilă
   desfășurarea pe un parc dintr-o singură imagine, fără pas manual per mașină.

6. **Separarea costului impus de obiectul observat de cel impus de observator**
   (`unstable` față de `skipped_capacity` / `skipped_shutdown`), fără de care
   metrica de divulgare n-ar putea spune care parte a golului aparține metodei.

7. **Treapta T1 ca afirmație verificabilă.** Vectorul pe care agentul îl
   trimite e calculat de același cod pe care serverul îl va rula pe fișierul
   întreg la T3, cu aceiași octeți pe Windows și pe Linux, iar citirea lui
   respinge orice valoare pe care extractorul cinstit n-ar putea-o produce.
   Ce spune agentul la T1 se poate verifica, nu doar crede.

---

## Ce urmează

**Treapta T3.** Rămâne trimiterea fișierului întreg, când T1 nu poate decide.
Regulile sunt în `PROTOCOL.md`. `collect_file_path`, din directiva de heartbeat, e un
câmp nefolosit.

**T1, măsurată pe parc.** Canalul e probat doar local. Lipsește o rulare pe mașinile
virtuale, cu predicțiile scrise înainte.

Ce s-a hotărât până acum vine din testele offline. Oracolul, adică verdictul motorului
pe fișierul întreg pentru fiecare conținut din corpus, e calculat și publicat în
[edr-server](https://github.com/ZiGabiZi/edr-server/blob/main/measurements/oracol-1-rezultate.md).
Testul offline după criteriul din `PROTOCOL.md` §2.4 a păstrat T1 pe scară și a
scos T2. O [comparație](https://github.com/ZiGabiZi/edr-server/blob/main/measurements/yara-agent-1-rezultate.md)
a măsurat și varianta în care agentul ar rula regulile YARA; ele rămân pe server,
ca un `nedetectat` să fie verificat, nu crezut.

**Mai puține evenimente.** Pârghia rămasă nu mai e dimensiunea unui eveniment,
ci câte se emit: un fișier scris de zece ori produce zece evenimente cu zece
amprente identice. Serverul nu le numără ca zece mașini și nu le escaladează de
zece ori, dar fiecare costă un plic pe fir.

**Fișierele deja existente.** La pornire, ca și la repunerea unui director sub
observer, agentul vede doar schimbările de acum încolo; ce era deja în director
nu se raportează. Scanarea inițială e un pas viitor.

**Ștergerile.** Agentul raportează crearea, modificarea și mutarea în zonă, dar
nu ștergerea sau mutarea în afara ei.

**Recuperarea fișierelor dintr-o rafală pierdută.** Windows ține notificările
necitite într-un buffer; dacă se umple, aruncă tot ce era în el. Pierderea e
semnalată: directorul și ora în log, `partial` la cel puțin un heartbeat livrat.
Fișierele din ea rămân însă neraportate până la următoarea lor schimbare; le-ar
recupera scanarea zonei. Cu bufferul vechi, de 64.000 de octeți, opt procese care
redenumeau fișiere cu nume lungi l-au umplut de 18 ori în 17 secunde, iar 2
fișiere din 304 puse între timp n-au fost văzute; cu 1 MiB, nicio depășire în
patru rulări. Pe o mașină cu două procesoare, la cam 6.500 de redenumiri pe
secundă, s-a umplut și bufferul de 1 MiB: 4 fișiere pierdute din 96, față de 15
din 27 cu cel vechi, fiecare depășire fiind semnalată.

**TLS.** Cheia de API circulă în clar. Partea de agent nu e doar schimbarea
schemei în URL: `requests` validează împotriva pachetului `certifi`, nu a
magazinului de certificate al Windows-ului, deci un CA intern instalat prin
politică de grup nu ar fi văzut. Iar un `SSLError` cade azi în eroarea de
transport generică, adică e reîncercat ca o pană de rețea, deși un certificat
invalid e ori configurare greșită, ori interpunere (edr-agent#15).

**Plafonul cozii sub eșec prelungit de autentificare.** Coada crește deliberat
nelimitat, dar plafonul general rămâne activ și elimină cele mai vechi intrări,
adică exact începutul unui incident (edr-agent#17).

**Debitul la cozi foarte adânci.** La zece mii de intrări, debitul scade de la
~170 la ~106 fișiere pe secundă: tracker-ul iterează peste toate intrările la
fiecare trecere a releaser-ului.

Problemele deschise: [issues](https://github.com/ZiGabiZi/edr-agent/issues).
