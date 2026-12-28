# Protocolul de divulgare progresivă — regulile

Document valabil pentru ambele repo-uri (`edr-agent`, `edr-server`). Cele două
exemplare trebuie să fie identice; sincronizarea lor se verifică la fel ca la
`AUTH.md`, `METRICS.md` și `CORPUS.md`.

Ce fixează: regulile după care endpoint-ul divulgă serverului un fișier treaptă
cu treaptă, doar cât trebuie ca serverul să ajungă la același verdict ca
motorul de analiză alimentat cu fișierul întreg. `METRICS.md` spune cum se
măsoară protocolul; documentul acesta spune cum funcționează. Cineva care îl
citește trebuie să-l poată implementa fără să întrebe nimic.

**Convenția de referințe**, aceeași ca în `METRICS.md`: `§N` fără altă
calificare trimite la o secțiune a **acestui** document; o secțiune din alt
contract se scrie calificat, `METRICS.md §4.1`; o secțiune a lucrării poartă
prefixul `L`.

**Stadiul** (22 decembrie 2026). Regulile au fost hotărâte pe hârtie, înainte
de orice cod.

- **Livrate pe fir:** T0 și banda minimă de la T0 (`METRICS.md` §3.5–§3.7).
- **Pe fir, din v13:** cererea T1, răspunsul la ea și confirmarea unui verdict T1
  (§6.9). Ce parte din cod e deja scrisă spun README-urile celor două repo-uri.
- **Doar definită aici:** treapta T3, care vine la v14.
- **Scoasă din scara implicită:** T2, după testul offline (§2.4). Regulile ei
  rămân scrise, dar nu se implementează.

---

## 1. Vocabularele, pe straturi

Un fișier primește valori pe mai multe straturi. Fiecare strat răspunde la altă
întrebare, iar valorile unui strat nu se folosesc în locul altuia. Cuvântul
„curat" nu apare în niciunul: o amprentă cunoscută nu e un verdict de
benignitate (`CORPUS.md` §5.4), iar motorul poate spune doar că n-a găsit
nimic.

| Strat | Întrebarea | Valorile | Stadiu |
|---|---|---|---|
| `hash_status`, pe agent | s-a putut calcula amprenta? | `ok`, `unstable`, `unreadable`, `too_large`, `vanished`, `skipped_capacity`, `skipped_shutdown` | livrat |
| dispoziția de la T0 | ce spun sursele externe despre amprentă? | `known_malicious`, `known_software`, `both_axes`, `unknown`, `reputation_unavailable` | livrat (`METRICS.md` §3.5) |
| banda de la T0 | se închide aici sau urcă? | `close_threat`, `close_known`, `escalate`, `inherit`, `hold` | livrat (`METRICS.md` §3.7) |
| închiderea prin verdict | există deja un verdict valabil pentru agentul acesta? | `close_verdict` (§5.2) | livrat; se scrie separat de bandă |
| starea pe hash | unde e conținutul pe scară? | §5.1 | livrat la T1, din v13; restul stărilor, definit |
| verdictul motorului | ce spune analiza? | `malițios`, `nedetectat`, `analysis_failed` | definit; pe fluxul serverului, la T1, din v13 |
| categoria de evaluare | protocolul a spus la fel ca oracolul? | `acord`, `ratare`, `alarmă`, `abținere`, `eșec tehnic`, `fără referință` | definit (`METRICS.md` §4.2) |

---

## 2. Treptele

| Treaptă | Ce urcă | Ce poate decide serverul | Cine garantează dovada | Octeți de conținut |
|---|---|---|---|---|
| T0 | amprenta și metadatele | reputația, memoria parcului, un verdict deja obținut pentru același conținut | agentul | 0 |
| T1 | vectorul de trăsături, cel mult 128 B | indicatorii cu dovada minimă T1 | agentul | 0 |
| T2 | regiuni cerute după nume | indicatorii pe regiunile primite; motorul rulează pe o reconstrucție rară, cu zero în rest | agentul | suma regiunilor |
| T3 | fișierul întreg | toți indicatorii: verdictul oracolului | **serverul**, care recalculează SHA-256 | dimensiunea fișierului |

Doar dovada T3 e verificată de server. T1 și T2 sunt afirmații ale agentului;
consecința e la §5.2 și §9.

**Scara implicită e T0 → T1 → T3** (hotărât pe 21 decembrie 2026). T2 n-a avut
putere la testul de la §2.4. Regulile ei din restul documentului rămân scrise, dar
se aplică doar dacă T2 revine pe scară, printr-o pre-înregistrare nouă: regiunile
(§2.3), confirmarea cu amprentele lor (§5.2) și câmpurile ei din canal (§6).
Rezultatele publicate se sprijină pe ele, deci nu se șterg.

**Regulile YARA rulează doar pe server** (hotărât pe 21 decembrie 2026). O
comparație offline a arătat că, rulate pe agent, ar scădea octeții brațului rece
de la 27,85 GiB la cel mult 37,90 MiB
(`edr-server/measurements/yara-agent-1-rezultate.md`). Rămân pe server din două
motive:

- **un `nedetectat` ar fi doar cuvântul agentului** (§9). Cu ele pe server,
  la `α = 1`, el vine dintr-un fișier pe care serverul l-a primit și l-a verificat;
- **scara ar deveni trivială:** cel mult 34 de conținuturi ar mai trece de T1, sub
  pragul de 100 al criteriului 1 (`METRICS.md` §3.7).

### 2.1 Vectorul T1

- **Formatul se recunoaște după conținut,** din primii octeți, nu după extensie.
  Extensia e deja pe server de la T0, din cale; nepotrivirea lor e un steag în
  vector. Excepție: scripturile și `html` sunt text, fără semnătură în primii
  octeți, deci se recunosc după extensie (§3.7).
- **Dimensiune fixă pe familie, cel mult 128 B.** Dacă un vector depășește
  plafonul, se taie câmpuri; plafonul nu se mută.
- **Fără șiruri și fără căi.** Doar valori agregate sau cuantificate, cu domeniu
  mărginit. Importurile și clasele de tokeni se trimit ca numere, nu ca nume.
- **Măsura, nu răspunsul.** Vectorul duce valoarea (entropia maximă, lungimea
  celei mai lungi linii), iar pragul cu care se compară stă în motor. Un prag
  nou nu cere un vector nou.
- **Un vector în afara domeniului se respinge,** nu se corectează: la T1 el e o
  afirmație a agentului (§9).
- **Un fișier `too_large` nu primește T1.**

Câmpurile și dimensiunile de mai jos sunt schema 1 din `pdp/schema.py`, singurul
loc care știe cum arată octeții (amendat pe 15 decembrie 2026, după
implementare).

| Partea | Câmpuri | Octeți | Vectorul întreg |
|---|---|---|---|
| antet | versiunea schemei, familia, steaguri (nepotrivire de extensie, fișier trunchiat, structură necitibilă) | 3 | |
| generală, orice fișier | entropia, proporția de octeți nuli și cea de octeți tipăribili, histograma pe 16 clase | 20 | 23 |
| PE | numărul de secțiuni; entropia lor minimă, maximă și medie; steaguri de secțiune (scriibilă și executabilă, punct de intrare anormal, nume de ambalator); regulile de antet încălcate; importuri ca bitmap (cele trei ale injectării, anti-depanare, încărcare dinamică) și numărul lor; dimensiunea overlay-ului; semnătura (§2.2) | 17 | 40 |
| scripturi (`ps1`, `bat`, `cmd`, `vbs`, `js`, `hta`, `wsf`, `py`) | limbajul; apariții pe 5 clase de tokeni (descărcare, execuție dinamică, codare, coduri de caractere, evaziune), plafonate; densitatea caracterelor de evadare; lungimea celei mai lungi linii; proporția de caractere non-ASCII | 11 | 34 |
| `lnk` | tipul țintei (interpretor, alt executabil, alt fișier, negăsită); lungimea argumentelor; cea mai lungă secvență de caractere albe din ele | 5 | 28 |
| `html` | numărul de scripturi, iframe-uri, formulare și trimiteri externe; steaguri de contrabandă; lungimea celui mai lung bloc base64 | 7 | 30 |
| `msi` (OLE) | numărul de fluxuri; acțiunile personalizate, ca număr și ca bitmap de tipuri; PE-uri încorporate; semnătura (§2.2) | 6 | 29 |
| arhive (`zip`, `jar`, `msix`) | numărul de intrări; raportul de compresie; steaguri (criptare, arhivă în arhivă, manifest Java, clase Java, nume de executabil, manifest de pachet Windows) | 5 | 28 |

Un vector poartă antetul, partea generală și **un singur** bloc de familie. Cel
mai mare are 40 de octeți. Entropia se calculează exact, pe 256 de clase, numai
cu întregi, și se trimite în miimi de bit, trunchiată: același fișier dă aceiași
octeți pe Windows și pe Linux. Când structura nu se poate citi, blocul familiei e
numai zerouri și o spune steagul din antet.

Ce nu are bloc propriu primește doar partea generală (§10).

### 2.2 Semnătura Authenticode

Serverul nu poate verifica o semnătură din regiuni: hash-ul ei acoperă tot
fișierul. Agentul o verifică local și pune rezultatul în vector, ca un cod:
nesemnat, validă, hash nepotrivit, lanț respins, necitibilă sau altă eroare.
Motorul folosește doar `validă`.

- **Aceeași bibliotecă și aceeași listă de certificate peste tot:** pe agent, pe
  server și pe gazda oracolului, `signify` 0.9.3 cu `mscerts` 2026.8.28 (amendat
  pe 15 decembrie 2026; textul inițial cerea API-ul Windows). API-ul Windows
  depinde de magazinul de certificate al mașinii și nu există pe Linux. Dacă
  agentul ar spune „nesemnat" și oracolul „semnat", agentul ar avea un scor mai
  mare decât oracolul și ar putea închide `malițios` ce oracolul lasă
  `nedetectat`, chiar și la `α = 1`.
- **Doar semnăturile încorporate în fișier;** e de ajuns ca una să fie validă.
  Semnătura prin catalog depinde de mașină, nu de conținut, iar oracolul e doar
  conținut (§3.6).
- **Politică fixă, fără nicio cerere de rețea,** deci fără verificarea revocării
  online. Certificatul se judecă la ora contrasemnăturii de timp; dacă lipsește,
  la 31 august 2026, 00:00 UTC, ziua corpusului. Același conținut dă același
  rezultat oricând.
- **La T1 și T2 e o afirmație a agentului,** nu o dovadă verificată (§9). **La T3
  serverul o recalculează** din fișierul primit, ca pe tot vectorul, și nu
  folosește valoarea trimisă de agent.

### 2.3 Regiunile T2

T2 nu e în scara implicită (§2); regulile de aici se aplică doar dacă revine.

Serverul cere regiunile **după nume**; agentul le rezolvă în offseturi și trimite
fiecare regiune cu numele, offsetul și lungimea ei.

| Familia | Regiunile |
|---|---|
| PE | `headers`, `imports`, `resources`, `entry_head`, `overlay_head`, `certificate` |
| `msi` (OLE) | `headers`, `ole_directory`, `custom_actions` |
| arhive | `headers`, `central_directory` |
| restul | `head`, `tail` |

- **Plafonul pe cerere** e 64 KiB, fixat în politică.
- **Un fișier de cel mult 64 KiB sare peste T2** și merge direct la T3: regiunile
  ar costa aproape cât fișierul.

**Unde începe și unde se termină fiecare** (hotărât pe 16 decembrie 2026,
înaintea testului de la §2.4). Toate pozițiile sunt pe disc, tăiate la sfârșitul
fișierului. Doi agenți trebuie să dea aceiași octeți (§5.2).

| Regiunea | De la | Până la |
|---|---|---|
| `headers`, la PE | începutul fișierului | `SizeOfHeaders` |
| `headers`, la `msi` și arhive | începutul fișierului | 512 octeți |
| `imports` | tabela de importuri | sfârșitul secțiunii ei |
| `resources` | directorul de resurse | sfârșitul secțiunii lui |
| `entry_head` | punctul de intrare | sfârșitul secțiunii lui |
| `overlay_head` | sfârșitul ultimei secțiuni de pe disc | tabela de certificate, dacă e după el, altfel sfârșitul fișierului |
| `certificate` | tabela de certificate | sfârșitul ei, cu mărimea din antet |
| `ole_directory` | primul sector al directorului OLE | ultimul lui sector |
| `custom_actions` | începutul fluxului tabelei `CustomAction` | sfârșitul fluxului |
| `central_directory` | directorul central | sfârșitul fișierului |
| `head`, `tail` | începutul fișierului | sfârșitul fișierului |

- **Plafonul se împarte egal** între regiunile familiei. O regiune mai scurtă
  decât cota ei se trimite întreagă, iar ce nu folosește se împarte din nou,
  egal, între celelalte. Din una mai lungă se trimite începutul, cât cota; doar
  din `tail` se trimite sfârșitul. Cotele sunt numere întregi, trunchiate, iar restul
  împărțirii nu se folosește. Mărimile nu se aleg de mână: ar fi câte o judecată
  pentru fiecare regiune.
- **Ce lipsește e o regiune goală:** un PE fără resurse, un punct de intrare în
  afara secțiunilor. Cota ei trece la celelalte.
- **Un flux OLE poate sta pe bucăți.** Regiunea se trimite atunci ca mai multe
  bucăți cu același nume, fiecare cu offsetul și lungimea ei, în ordinea
  fluxului.
- **O structură necitibilă** se trimite ca `head` și `tail`.
- **`headers` la `msi` și arhive** nu era în lista inițială. Multe reguli YARA
  citesc primii octeți ai fișierului, iar o citire din afara octeților primiți
  face potrivirea nefolosibilă (§3.1).

### 2.4 Regula de putere

O treaptă există doar dacă schimbă, pe corpus, decizia celei de dinainte. Se
verifică offline, cu oracolul și vectorii calculați pe gazdă, înaintea codului
de protocol. O treaptă fără putere se scoate din scara implicită și se
raportează; nu e un eșec, e un rezultat.

**Ce înseamnă putere** (hotărât pe 16 decembrie 2026, înaintea testului). O
treaptă rămâne pe scară doar dacă le îndeplinește pe amândouă:

1. **schimbă decizia:** închide cel puțin un conținut pe care treptele de
   dinainte îl lasă deschis;
2. **economisește octeți:** scara cu ea trimite mai puțin decât scara fără ea.
   Condiția trebuie să țină și după ce cel mai mare fișier închis de ea e scos
   din ambele scări, ca rezultatul să nu depindă de un singur fișier.

Prima condiție singură ar păstra o treaptă care închide un fișier și îi costă
degeaba pe toate celelalte: ce nu se închide urcă oricum întreg la T3.

- **Unde se judecă:** la `θ = 10`, la punctul declarat (§4.3), pe brațul rece
  (`METRICS.md` §3.7). Brațul semiînzestrat și grila lui `α` se raportează
  alături.
- **În ce ordine:** întâi T1, față de scara care trece de la T0 direct la T3;
  apoi T2, față de scara rămasă după primul pas.
- **Cât costă o cerere:** 1 KiB la T1 și la T2, plus octeții regiunilor la T2.
  Cei 1 KiB sunt o judecată, aleasă larg, cât timp plicul cererii nu există:
  vectorul are cel mult 40 de octeți. Cererea T3 economisită nu se scade, deci
  socoteala e în defavoarea treptei.

**Ce a ieșit** (16 decembrie 2026, `edr-server/measurements/putere-1-rezultate.md`):

| Treapta | Cereri | Închise | Octeți economisiți | Putere |
|---|---|---|---|---|
| T1 | 919 | 54 | 54,56 MiB, adică 0,19% | da: rămâne pe scară |
| T2 | 559 | 1 | −23,14 MiB | nu: iese din scara implicită |

Rezultatul ține de oracolul, de regiunile și de corpusul de acum. Alte regiuni sau
alte reguli YARA cer o pre-înregistrare nouă, nu o reinterpretare a acestui test.

---

## 3. Motorul și oracolul

### 3.1 Indicatorul

Motorul e o listă versionată de indicatori. Fiecare are:

| Câmp | Ce e |
|---|---|
| `id` | numele stabil, care apare în explicația verdictului |
| `formate` | familiile pe care se aplică; pe celelalte nu contează |
| `dovada` | dovada minimă la care se poate evalua: `T1`, o regiune numită sau `T3` |
| `pondere` | un număr fix; pozitiv pentru semnale de pericol, negativ pentru cele de încredere (de exemplu semnătura validă) |
| valoarea | 0 sau 1; o trăsătură continuă devine indicator printr-un prag fixat dinainte |

Fiecare indicator își declară **cea mai îngustă** dovadă care îi ajunge. Regulile
YARA nu și-o declară: regulile publice n-au un câmp pentru asta. Dovada lor se
deduce din condiție, de un program, nu se scrie de mână.

**Regula timpurie** (hotărât pe 15 decembrie 2026) e o regulă YARA care poate
rula la T2, pe reconstrucția rară: regiunile primite la locul lor, zerouri în
rest, la lungimea fișierului. I se cere un singur lucru: **dacă se potrivește pe
reconstrucție, se potrivește și pe fișierul întreg.** Invers nu i se cere, fiindcă
la T2 tăcerea nu decide nimic (§3.3). Restul regulilor sunt T3. Garanția are două
jumătăți.

*Înainte de scanare, pe textul regulii.* Găsirea mai multor șiruri nu are voie să
stingă regula, deci condiția poate folosi doar:

- prezența unui șir, „cel puțin N dintre ele" și un număr minim de apariții, cu
  `and` și `or`; șirurile pot fi oriunde sau într-un loc dat;
- mărimea fișierului, cunoscută de la T0;
- octeți citiți la o poziție dată și câmpuri de format, dacă se știe din ce
  regiune se citesc.

Rămân la T3 negațiile, numărul exact sau maxim de apariții, poziția ori lungimea
unei apariții, calculele peste intervale de octeți (entropie, hash), șirurile
marcate `private`, pe care YARA nu le raportează, expresiile regulate cu
`fullword` și regulile care depind de altă regulă. La o expresie cu `fullword`,
YARA alege întâi o lungime și abia apoi verifică dacă e cuvânt întreg, iar
alegerea poate depinde de octeți aflați oricât de departe de potrivire. Ce nu se
recunoaște sigur rămâne tot la T3: o regulă timpurie trimisă greșit la T3 costă
octeți, una T3 trimisă greșit la timpurii ar putea da `malițios` unde oracolul
nu dă.

*După scanare, pe fiecare potrivire.* Fiecare apariție raportată a regulii
trebuie să stea întreagă în octeții primiți, cu încă doi octeți primiți pe
fiecare parte, dacă fișierul nu se termină acolo; la fel, octeții citiți la o
poziție dată. Altfel, potrivirea acelei reguli nu se folosește: zerourile din
reconstrucție pot completa un șir care nu există sau pot face dintr-o bucată de
cuvânt un cuvânt întreg.

### 3.2 Scorul și verdictul

Scorul e suma ponderilor indicatorilor aprinși. Cu tot fișierul, verdictul e
`malițios` dacă scorul atinge pragul `θ`, altfel `nedetectat`. Un fișier pe care
motorul nu-l poate analiza primește `analysis_failed`.

**O scanare YARA nereușită înseamnă „nu știu", niciodată „nu s-a potrivit"**
(hotărât pe 15 decembrie 2026). Nereușită e o scanare oprită de o eroare, una
care a depășit limita de timp sau una în care YARA a încetat să numere un șir
prea frecvent; în ultimul caz nici potrivirile celorlalte reguli nu se folosesc.
Grupul `yara` rămâne atunci neevaluat:

- la T2, fișierul urcă, la fel ca fără potrivire;
- la T3, verdictul e `malițios` dacă marginea de jos atinge singură `θ`, altfel
  `analysis_failed`, cu motivul.

Limita de timp depinde de viteza mașinii, deci se alege largă și se
pre-înregistrează; o expirare nu produce niciodată `nedetectat`.

### 3.3 Intervalul

Cu dovadă parțială, indicatorii evaluați își dau valoarea, iar cei neevaluați
pot fi încă 0 sau 1:

- **marginea de jos** = scorul evaluat + suma ponderilor **negative** neevaluate;
- **marginea de sus** = scorul evaluat + suma ponderilor **pozitive** neevaluate.

**Indicatorii care măsoară același lucru formează un grup,** iar grupul intră în
scor o singură dată, cu ponderea lui, oricâți membri s-ar aprinde. Altfel un
program doar împachetat ar aduna cinci semne ale aceleiași împachetări. Grupurile
sunt `pe_ambalat`, `script_ascuns` și `yara`, în care membrii sunt regulile din
ruleset. Starea grupului vine din starea membrilor:

- un membru aprins aprinde grupul, chiar dacă alții sunt neevaluați;
- toți evaluați și stinși îl sting;
- altfel grupul e neevaluat, iar ponderea lui intră în margini ca a unui
  indicator neevaluat.

Grupul `yara` se aprinde deci la T2 printr-o regulă timpurie (§3.1), dar se poate
stinge doar la T3, după ce au rulat toate regulile. Fiecare membru aprins apare
separat în explicația verdictului.

Cu dovada întreagă, marginile coincid și dau exact scorul oracolului: un fișier
închis numai când tot intervalul e de aceeași parte a pragului primește, prin
construcție, verdictul oracolului. Garanția privește fișierele pentru care
oracolul are un verdict; `analysis_failed` nu e unul (§3.2).

### 3.4 Ponderile și pragul

Se fixează de mână, înainte de rulare, din literatură și din regulile publice,
și se pre-înregistrează odată cu motorul. Nu se învață pe corpus: ar fi date
privite înaintea testului. Calitatea lor nu poartă afirmația lucrării; rata de
detecție față de etichete rămâne context (`METRICS.md` §5).

### 3.5 Invarianța de regiune

Pentru fiecare indicator, un test: valoarea lui pe reconstrucția rară, cu
regiunile pe care le declară, e egală cu valoarea pe fișierul întreg. Un
indicator care citește în afara regiunii declarate ar strica garanția de la
§3.3 fără să se vadă. Pentru regulile YARA timpurii, testul verifică doar
direcția de la §3.1: nicio potrivire folosită la T2 nu lipsește pe fișierul
întreg.

### 3.6 Oracolul

- **Definiția** rămâne cea din `METRICS.md` §4.1: verdictul aceluiași motor,
  alimentat cu fișierul întreg.
- **Se calculează o dată pe hash,** acolo unde stă fișierul: pentru corpus, pe
  gazdă. Verdictul e legat de conținut, deci locul nu schimbă rezultatul; un test
  de invarianță verifică asta.
- **E doar analiza conținutului.** Reputația (MalwareBazaar, RDS) nu intră în
  oracol: altfel oracolul s-ar schimba între brațul rece și cel semiînzestrat.
  Banda de la T0 rămâne o scurtătură a protocolului, cu acordul ei măsurat față
  de oracol.
- **Rulesetul** e public, cu licență clară, înghețat la o versiune. Nicio regulă
  nu se scrie pe corpusul de evaluare. E pachetul `core` din YARA Forge, release-ul
  `20260830`, ultimul dinaintea corpusului, din care rămân doar regulile care:
  - au o licență declarată în `meta:`;
  - citesc numai conținutul: fără variabile externe, ca numele fișierului, și
    fără module care depind de mașină sau de oră.
- **Amprenta rulesetului** e SHA-256 peste exact octeții dați compilatorului:
  liniile `import`, apoi regulile rămase, în ordinea din arhivă, separate de câte
  o linie goală, în UTF-8, cu capete de linie LF și una la final. Regulile nu se
  redistribuie; oricine le reface din arhiva publică și compară amprenta.
  Versiunea YARA nu intră în ea: e fixată în `requirements.txt`, ca a celorlalte
  biblioteci, și se pre-înregistrează.
- **Cheia verdictului** e `(sha256, clasa_extensiei, versiune_motor,
  amprenta_rulesetului, treaptă_de_dovadă)`; clasa extensiei e la §3.7.
- **La T1 amprenta rulesetului e goală** (28 decembrie 2026). Acolo nu rulează nicio
  regulă, deci un ruleset nou nu poate schimba verdictul și n-are de ce să-i schimbe
  cheia. Ponderea grupului `yara`, care intră în margini, ține de versiunea motorului.
- **Pre-înregistrarea și verdictele sunt doi pași,** în fișiere separate din
  `edr-server/measurements/`, amândoi comiși și împinși înaintea oricărei rulări
  de protocol (amendat pe 15 decembrie 2026; textul inițial punea verdictele în
  pre-înregistrare):
  1. **înaintea rulării oracolului,** pre-înregistrarea: versiunea motorului cu
     amprenta codului, ponderile și pragul (§3.4), versiunea YARA, amprenta
     rulesetului și amprenta tabelului cu extensia fiecărui hash (§3.7);
  2. **după rulare,** ca rezultat: verdictul pe fiecare hash din manifest.

  Ordinea arată că motorul, rulesetul și extensiile erau fixate înainte ca
  vreun verdict să fie cunoscut.

### 3.7 Extensia face parte din intrare

Hotărât pe 11 decembrie 2026, înaintea oricărui cod T1.

Aceiași octeți pot primi scoruri diferite sub extensii diferite: un script e
analizat ca script doar dacă extensia îl numește așa. Fixture-ul `tokens.ps1`
din `edr-agent` are, fără YARA, scorul 20 ca `.ps1` și 0 ca `.txt`. Un verdict
ținut doar pe amprentă ar lăsa un atacator să trimită întâi fișierul ca `.txt`, să primească
`nedetectat` și apoi să-l redenumească; redenumirea ar moșteni închiderea, pe tot
parcul, chiar și cu dovadă T3.

**Clasa extensiei** e singurul lucru pe care motorul îl citește din cale. Se
calculează din listele lui `pdp`:

| Clasa | Extensiile |
|---|---|
| câte una pentru fiecare limbaj de script | `ps1`, `bat`, `cmd`, `vbs`, `js`, `hta`, `wsf`, `py` |
| `html` | `html`, `htm` |
| `pe`, `msi`, `lnk`, `arhivă` | lista fiecărei familii |
| `altă_extensie_cunoscută` | documente și media |
| `necunoscută` | orice altceva, inclusiv fișierele fără extensie |

- **Unitatea verdictului e conținutul împreună cu clasa extensiei lui.** În §4–§6
  și în `METRICS.md` §3.1, „conținut" înseamnă această pereche: starea, cererea
  în zbor, verdictul și confirmarea sunt pe ea. Reputația, prevalența și banda de
  la T0 rămân pe `sha256`.
- **O clasă nouă nu înseamnă mereu o cerere nouă.** Pentru un PE, `msi`, `lnk` sau
  o arhivă, extensia schimbă doar steagul de nepotrivire, deci serverul
  recalculează verdictul din dovada pe care o are. La fel dacă are fișierul
  întreg. Cere un T1 nou doar pentru celelalte fișiere, unde blocul vectorului
  depinde de extensie.
- **Dovada se calculează cu extensia evenimentului** numit de `client_event_id`
  în cerere (§6.1).
- **Oracolul folosește extensia cu care fișierul a ajuns pe endpoint,** nu numele
  sub care e păstrat pe gazdă. În corpus, fiecare dintre cele 1494 de conținuturi
  are o singură extensie (verificat în `masuratoare-2.5-parc-esalonat-r2`), deci
  rămâne un singur verdict pe amprentă.

---

## 4. Decizia pe treaptă și costul

### 4.1 Decizia

La fiecare dovadă nouă, serverul recalculează intervalul și ia exact una dintre:

| Condiția | Decizia |
|---|---|
| marginea de jos ≥ `θ` | închis `malițios` |
| marginea de sus relaxată (§4.2) < `θ` | închis `nedetectat` |
| intervalul traversează `θ` și politica permite o treaptă care îl poate îngusta | escaladează (§4.4) |
| intervalul traversează `θ` și plafonul e atins | `nedecis_sub_politica` |

### 4.2 Relaxarea `α`

Marginea de sus relaxată = scorul evaluat + `α` × suma ponderilor pozitive
neevaluate. Marginea de jos nu se relaxează.

- `α = 1` e modul strict: nicio închidere nu contrazice oracolul.
- `α < 1` închide mai devreme ca `nedetectat`, adică exact direcția care poate
  produce ratări.
- Grila baleiată, fixată în pre-înregistrare: `α` ∈ {1; 0,75; 0,5; 0,25; 0}.
  Frontiera octeți–divergență din `METRICS.md` §4.3 e curba lui `α`.

### 4.3 Punctul de funcționare declarat

Punctul declarat, la care `METRICS.md` §4.3 cere zero ratări, e **`α = 1` cu
banda `t0-min-1`**, politica declarată în `METRICS.md` §3.7 (hotărât pe 30
noiembrie 2026).

- **Deasupra lui T0** nicio închidere nu contrazice oracolul, prin construcție
  (§3.3).
- **La T0**, `close_known` închide fișiere din RDS pe care motorul le-ar putea
  marca. Ratările de la punctul declarat pot veni doar de acolo, deci criteriul 4
  rămâne un test real: o amprentă cunoscută nu e un verdict de benignitate
  (`CORPUS.md` §5.4). Cifra care îl decide e la `METRICS.md` §4.3.
- **`t0-min-1-strict`** se raportează alături, ca singurul punct cu divergență
  zero prin construcție, la toate treptele.

Criteriile 2, 3 și 5 se judecă la același punct: octeții sunt sub always-upload,
marginalul endpoint-urilor următoare e sub al primului (`METRICS.md` §3.1) și
abținerile sunt sub 10%? Punctele cu `α < 1` se raportează ca frontieră, nu ca
afirmație.

### 4.4 Sărirea treptelor

Serverul cere treapta următoare doar dacă ea poate evalua cel puțin un indicator
încă neevaluat care schimbă marginea. Altfel o sare: dacă singurii indicatori
rămași cer tot fișierul, se trece direct la T3. Scara rămâne fixă ca ordine, nu
ca drum (§8). În scara implicită (§2), ce nu se
decide la T1 urcă direct la T3.

### 4.5 Funcția de cost

Pragul `θ` aparține oracolului și nu se derivă din costuri. Din costuri se alege
`α`:

`cost(α) = λ · octeți + μ · latență + C_FN · ratări + C_FP · alarme + C_A · abțineri`

- `λ` și `μ` aduc octeții și latența măsurate la aceeași unitate.
- `C_FN`, `C_FP` și `C_A` sunt politică și nu se fixează: pentru fiecare raport
  între ele, cel mai bun `α` se citește de pe frontieră.

### 4.6 Ce se măsoară pe treaptă

Octeții divulgați (din registrul de fir), latența până la verdict, câte
conținuturi se închid acolo și câte trepte au fost sărite.

---

## 5. Mașina de stări pe hash

### 5.1 Stările

Starea e pe **conținut**, cu clasa extensiei lui (§3.7), una pentru tot parcul.
Fiecare eveniment care poartă perechea primește la final starea ei.

| Starea | Înțeles |
|---|---|
| `dispus_T0` | banda de la T0 a decis |
| `cerut_Tk` | o cerere pentru treapta `k` e în zbor sau așteaptă să plece (§5.3, §5.4) |
| `notat_Tk` | dovada treptei `k` a sosit și intervalul e recalculat |
| `inchis` | verdict, cu treapta la care s-a obținut |
| `esuat` | cererea curentă a eșuat (agent offline, expirare, `content_gone`, `content_changed`, `content_unreadable`, `refused_unknown`, `refused_policy`, `unsupported`, `agent_error`) |
| `nedecis_tehnic` | niciun agent nu mai poate da dovada și niciunul n-a refuzat-o din politică; sau dovada e întreagă, la T3, dar scanarea a eșuat (`analysis_failed`, §3.2) |
| `nedecis_sub_politica` | intervalul traversează încă pragul și treapta următoare e oprită de politică: de plafonul serverului sau de cel al agenților care o puteau da |

| Din | În | Când |
|---|---|---|
| `dispus_T0` | `inchis` | banda închide la T0 |
| `dispus_T0` | `cerut_Tk` | banda escaladează |
| `dispus_T0`, din `hold` | `inchis` sau `cerut_Tk` | depozitul de reputație răspunde din nou (§5.8) |
| `cerut_Tk` | `notat_Tk` | dovada a sosit |
| `cerut_Tk` | `esuat` | eșec al agentului întrebat |
| `esuat` | `cerut_Tk` | mai există un agent care poate fi întrebat (§5.3) |
| `esuat` | `nedecis_tehnic` | nu mai există niciunul și niciunul n-a răspuns `refused_policy` |
| `esuat` | `nedecis_sub_politica` | nu mai există niciunul și cel puțin unul a răspuns `refused_policy` |
| `notat_T3` | `nedecis_tehnic` | scanarea YARA n-a reușit, iar structura singură nu atinge `θ` (§3.2) |
| `nedecis_tehnic`, din lipsa dovezii | `cerut_Tk` | un agent nou raportează amprenta (§5.8) |
| `nedecis_sub_politica`, din refuzul agenților | `cerut_Tk` | un agent care n-a fost întrebat raportează amprenta (§5.8) |
| `inchis` din T1 sau T2 | `cerut_T3` | o altă dovadă o contrazice pe prima; sau doi agenți cu alt extractor au dat aceeași dovadă, iar din ea nu iese un verdict (§5.2) |
| `inchis` din T1 sau T2 | `nedecis_sub_politica` | la fel, dar plafonul serverului nu permite T3 |
| `inchis` doar de reputație | `cerut_Tk` | o vedere nouă pe care banda o trimite la analiză (§5.8) |
| `notat_Tk` | `inchis` | intervalul nu mai traversează pragul (§4.1) |
| `notat_Tk` | `cerut_Tk` | o treaptă următoare utilă (§4.4) |
| `notat_Tk` | `nedecis_sub_politica` | plafonul serverului e atins |
| `nedecis_sub_politica`, din plafonul serverului | `cerut_Tk` | plafonul serverului urcă și permite treapta următoare (§5.5) |
| `nedecis_sub_politica`, din plafonul serverului | `inchis` | doi agenți cu alt extractor au dat aceeași dovadă, iar din ea iese un verdict (§5.2) |

**Abținerea** din criteriul 5 e doar `nedecis_sub_politica`. Eșecurile tehnice
au categoria lor (`METRICS.md` §4.2) și nu se adună la abțineri.

**O scanare nereușită la T3 nu cere nimic altui agent** (15 decembrie 2026).
Serverul are deja tot conținutul, verificat prin amprentă; o a doua cerere ar
aduce aceiași octeți la aceeași scanare. Până la această precizare, cazul nu avea
nicio tranziție.

**Cererea de confirmare nu schimbă starea.** Cât a doua dovadă (§5.2) e în lucru,
conținutul rămâne `inchis`. Cererea se ține separat, în tabelul cererilor, și e
singura în zbor pentru conținutul acela (§5.6). Agentul care a dat prima dovadă
primește deci în continuare `close_verdict`, iar ceilalți așteaptă confirmarea.

### 5.2 Memoria verdictelor

Un verdict obținut închide la T0 vederile următoare ale aceluiași conținut.
Închiderea se numește `close_verdict`:

- un verdict din dovadă **T3** închide pe orice agent;
- un verdict obținut doar din **T1 sau T2** închide doar pe agentul care a dat
  dovada; ceilalți își trimit propria dovadă pentru treapta care a decis: la
  T1 vectorul, la T2 vectorul și amprentele regiunilor (mai jos). Când un al
  doilea agent trimite aceeași dovadă, verdictul se extinde la tot parcul.

Motivul e §9: un agent compromis poate minți la T1 sau T2, iar fără regula
aceasta un singur endpoint ar putea închide o amprentă pe toate celelalte. În
ambele direcții: un fals `nedetectat`, sub relaxare (§4.2), sau un fals
`malițios`, care ar declanșa răspunsul pe toate mașinile pentru un fișier
legitim.

**`close_verdict` se scrie separat de bandă,** hotărât pe 28 decembrie 2026,
înaintea codului. Textul inițial îl făcea un rând al benzii, verificat înaintea
dispoziției. Un rând nou ar fi schimbat însă politica `t0-min-1`, pe care se
sprijină pragurile deja fixate (`METRICS.md` §3.7).

- **Se verifică la fiecare vedere cu amprentă,** oricare ar fi decizia benzii. Un
  conținut cu verdict rămâne închis și dacă apare între timp în RDS, și dacă
  depozitul de reputație nu răspunde.
- **Decizia benzii se scrie alături,** neschimbată.
- **Amândouă rămân cum au fost la sosire.** Dacă o dovadă contrazice mai târziu
  verdictul, vederile dinainte își păstrează închiderea, iar cele noi nu o mai
  primesc.

**Confirmarea**, hotărâtă pe 11 decembrie 2026:

- **Contează cea primită, nu cea cerută.** Dacă agentul întrebat eșuează sau
  refuză, e întrebat următorul care a raportat conținutul. După prima confirmare
  primită nu se mai cere alta. Până atunci verdictul rămâne valabil doar pe
  agentul care a dat dovada.
- **Se compară numai dovezi comparabile:** aceeași clasă de extensie (§3.7) și
  aceeași versiune a extractorului `pdp`, pe care agentul o trimite lângă vector
  (§6.3.1). La un verdict T2, și aceeași listă de regiuni, cerută după nume, și
  același plafon pe cerere (§2.3); altfel doi agenți cinstiți pot da amprente
  diferite. O diferență între versiuni nu spune nimic despre agent; serverul
  întreabă alt agent. Precizat pe 28 decembrie 2026: la PE, `msi`, `lnk` și
  arhive, o dovadă dată sub altă extensie se aduce întâi la aceeași clasă. Acolo
  extensia schimbă doar steagul de nepotrivire, pe care serverul îl recalculează.
- **Dacă două dovezi comparabile diferă,** unul dintre agenți minte sau e
  stricat, iar serverul nu poate spune care. Verdictul nu se mai folosește, iar
  conținutul trece în `cerut_T3`: fișierul întreg e singura dovadă pe care
  serverul o verifică singur. Din el serverul recalculează și vectorul, deci află
  ce agent a greșit și îl scrie în jurnal. Dacă plafonul nu permite T3,
  conținutul rămâne `nedecis_sub_politica`.
- **Doi agenți de acord cântăresc mai mult decât primul,** precizat pe 28
  decembrie 2026. Cât parcul are două versiuni de extractor, a doua și a treia
  dovadă pot fi la fel între ele, dar necomparabile cu prima. Decide atunci prima
  dovadă, în ordinea sosirii, pe care au dat-o la fel doi agenți; cât nu există
  una, decide prima sosită. Dacă dovada celor doi duce la un verdict, el e
  confirmat, pentru tot parcul. Dacă nu duce, verdictul dat de prima se retrage,
  iar conținutul trece în `cerut_T3` sau, dacă plafonul nu permite, în
  `nedecis_sub_politica`. Altfel un singur agent, cu o versiune inventată, și-ar
  ține verdictul în viață împotriva tuturor celorlalți. Retragerea se scrie în
  jurnal, dar nu e o contradicție și nu se numără ca una. O contradicție are
  întâietate: cât există, nu decide nicio dovadă.
- **Contradicțiile se numără separat.** Între agenți cinstiți, cu același
  extractor, numărul e zero prin construcție; orice valoare peste zero se explică
  înainte ca rularea să fie publicată.

**Confirmarea se face cu dovada treptei care a decis**, hotărât pe 13 decembrie
2026:

- **Un verdict T1** se confirmă cu un vector T1 identic.
- **Un verdict T2** se confirmă cu un vector T1 identic **și** cu amprentele
  regiunilor: pentru fiecare regiune, numele, offsetul, lungimea și SHA-256-ul
  octeților ei. Indicatorii structurali sunt evaluați deja la T1, iar T2 adaugă
  doar indicatorii a căror dovadă e o regiune numită (§3.1), azi regulile YARA
  timpurii. Vectorul singur nu atinge deci dovada care a decis. T2 poate închide
  doar `malițios`, la orice `α`, fiindcă regulile YARA contează ca un singur
  grup: la T2 grupul se aprinde dacă potrivește o regulă timpurie, altfel
  rămâne neevaluat până la T3 (§3.3). Un agent compromis ar trimite un vector
  cinstit și regiuni false, iar un vector identic de la un agent cinstit ar
  extinde fals `malițios`-ul la tot parcul.
- **Cererea de confirmare poartă doar numele regiunilor** (§6.1): nici
  offseturile, nici amprentele primului agent, pe care un al doilea agent
  compromis le-ar putea doar repeta. Serverul le compară cu amprentele
  regiunilor primite de la primul agent, calculate și păstrate la primire
  (§5.6): regiunile pot fi șterse la termenul de retenție (§9), amprentele nu.
- **Amprentele sunt la fel de exacte ca regiunile întregi** și nu poartă niciun
  octet de conținut, deci confirmarea rămâne ieftină: amprentele celor șase
  regiuni ale unui PE au sub 1 KiB, iar confirmarea întreagă, cu vectorul, în
  jur de 1 KiB, nu până la 64 KiB. Unui server cinstit nu-i divulgă nimic nou,
  fiindcă are deja regiunile; ce poate afla un server compromis e la §6.5.
- **Amprentele compară doi agenți, nu dovedesc regiunile.** Ca la T1, doi agenți
  compromiși care se înțeleg trec de comparație. Verificarea regiunilor însele
  rămâne arborele Merkle din §10.

Până la 13 decembrie 2026, regula îi cerea celui de-al doilea agent doar T1,
oricare ar fi fost treapta verdictului; canalul nu avea încă niciun cod. Regula
fusese gândită împotriva unui fals `nedetectat`, pe care T2 nu-l poate produce
(mai sus); direcția opusă nu fusese luată în calcul.

### 5.3 Pe cine întreabă serverul

Dintre agenții care au raportat amprenta (registrul de prevalență,
`METRICS.md` §3.6), pe cel online cu vederea cea mai recentă. La eșec, pe
următorul, în ordinea recenței.

Precizat pe 22 decembrie 2026, înaintea codului:

| Agentul | Ce face serverul |
|---|---|
| oprit (90 de secunde fără heartbeat) | îl întreabă pe următorul. Dacă nu are pe cine, conținutul așteaptă, iar cererea pleacă din nou când agentul revine |
| a răspuns că nu poate sau a refuzat | nu-l mai întreabă pentru aceeași raportare |
| e pornit, dar a lăsat cererea să expire (§5.4) | la fel. Un agent v12, care ignoră cererile, ajunge aici |
| a raportat conținutul acum mai mult de 7 zile | nu-l întreabă: agentul nu mai ține minte evenimentul (§6.2) |

- **Oprit nu înseamnă inexistent.** Un fișier văzut o singură dată, pe o mașină
  oprită peste noapte, ar rămâne altfel nedecis până îl raportează din nou cineva.
- **Când nu mai e nimeni de întrebat sau de așteptat,** conținutul trece în
  `nedecis_tehnic` sau `nedecis_sub_politica`, după §5.1. Costul declarat: poate
  aștepta până la 7 zile.
- **Cele 7 zile se numără din `received_at`,** pe ceasul serverului. Un
  `refused_unknown` nu mai vine deci din retenție decât la limită, așa că
  avertismentul lui (§6.3) merită citit.
- **Fiecare încercare are alt `request_id`.** Un răspuns la încercarea veche
  primește 410 (§6.4).
- **După o repornire a serverului** registrul agenților e gol. Tăcerea fiecăruia se
  numără de la pornire, ca nimeni să nu pară oprit înainte să fi avut timp să
  trimită un heartbeat.

### 5.4 Expirarea

O cerere expiră după un număr fix de intervale de heartbeat, declarat în
politică. Expirarea e eșec al agentului întrebat, nu abținere.

Hotărât pe 22 decembrie 2026:

- **Un agent are cel mult 8 cereri deschise.** Restul conținuturilor așteaptă pe
  server. Așteptarea nu e eșec: la o copiere mare de fișiere, cele peste plafon ar
  pica altfel doar fiindcă au sosit deodată.
- **Fișierele văzute live au întâietate** (29 decembrie 2026). Dintre cererile care
  așteaptă, pleacă întâi cele pentru conținuturi pe care agentul le-a raportat live,
  apoi cele pentru conținuturi știute doar din scanarea zonei (`file_found`). În
  fiecare grupă, întâi cele mai vechi. Prima scanare a unei mașini poate lăsa mii de
  cereri în așteptare, iar la probă plecau cam două pe secundă: după 10.000 de fișiere
  necunoscute, unul nou ar fi așteptat peste o oră. Costul: cât timp apar fișiere noi
  fără pauză, cele din scanare așteaptă, iar după 7 zile conținutul lor poate rămâne
  nedecis (§5.3).
- **O cerere expiră după 30 de intervale,** adică 5 minute la cadența de 10
  secunde. Agentul servește cererile pe rând, iar un calcul poate dura 30 de
  secunde (§7), deci 8 cereri pot cere 4 minute. Exemplul de dinainte, 3 intervale,
  era cât un singur calcul.
- **Timpul curge de la prima trimitere** a cererii într-un răspuns la heartbeat, nu
  de când a fost creată: așteptarea de pe server nu e vina agentului.
- **O repornire a serverului dă din nou termenul întreg** (28 decembrie 2026). El se
  numără de la prima trimitere sau de la pornirea serverului, oricare e mai târzie:
  cât serverul e oprit, agentul nu are cui să răspundă. E regula de la tăcerea
  agentului (§5.3). Costul: după o repornire, un agent care nu răspunde ține
  conținutul pe loc cu până la 5 minute în plus.
- **Un agent oprit eșuează la 90 de secunde de tăcere,** fără să se aștepte
  expirarea.

Costul declarat: un agent pornit, care nu răspunde, ține un conținut pe loc până la
5 minute.

### 5.5 Plafonul de divulgare

Treapta maximă permisă de politică: `T1` sau `T3`, una pe toată politica. `T2` ar
avea sens doar dacă treapta revine pe scară (§2).
Un plafon pe director rămâne extensie (§10).

**La v13 plafonul e `T1`** (hotărât pe 22 decembrie 2026), fiindcă T3 nu există
încă. Ce nu se decide la T1 devine `nedecis_sub_politica`, iar vectorul se
păstrează.

- **Când plafonul urcă la `T3`,** conținuturile oprite de el se redeschid: serverul
  cere direct T3, fără alt T1. O vedere nouă nu e necesară. Cererile intră în
  aceeași așteptare ca restul (§5.4).
- **De ce nu rămân „în lucru":** nimeni nu lucrează la ele, iar celelalte mașini cu
  același fișier ar aștepta o cerere care nu există (§5.8).
- **Costul declarat:** la o rulare cu plafonul `T1`, toate se numără la abțineri,
  deci criteriul 5 (`METRICS.md` §3.7) nu se judecă pe ea.

### 5.6 Ce se stochează

Patru tabele lângă evenimente: starea pe hash, cererile de divulgare, dovezile
primite (vectorii, regiunile, fișierul T3, criptat) și verdictele, imuabile, cu
cheia de la §3.6. O singură cerere în zbor pe conținut (§3.7) e impusă de bază, nu
doar de cod: doi agenți care îl raportează în aceeași secundă produc o singură
cerere; celelalte vederi primesc `inherit` (§5.8). Pentru regiuni se păstrează
și amprentele lor, calculate la primire, cât timp există verdictul: confirmarea
unui verdict T2 (§5.2) se face pe ele, nu pe regiunile însele. Lângă fiecare
răspuns se păstrează și mărimea corpului cu care a venit (`METRICS.md` §7.5).

### 5.7 Un ruleset nou

Verdictele se recalculează din dovezile stocate. Dacă intervalul nou traversează
pragul, amprenta se redeschide și cere treapta lipsă, cu un plafon de cereri pe
minut.

### 5.8 O vedere nouă a unui conținut cunoscut

Hotărât pe 11 decembrie 2026, înaintea oricărui cod T1.

Banda de la T0 și mașina de stări răspund la întrebări diferite. Banda spune dacă
un conținut **are nevoie** de analiză; mașina de stări spune dacă analiza lui
**e deja în lucru** sau terminată. Când banda dă `escalate` sau `inherit`, ce se
face de fapt depinde de starea amprentei:

| Starea amprentei | Ce se face |
|---|---|
| analiză în lucru (`cerut_Tk`, `notat_Tk`) | `inherit`: vederea așteaptă cererea aceea |
| verdict din T3, verdict confirmat de doi agenți sau verdict obținut chiar de la agentul acesta | `close_verdict`, la orice decizie a benzii (§5.2) |
| verdict din T1 sau T2, de la un singur alt agent, fără confirmare în lucru | i se cere și acestui agent, ca a doua dovadă, dovada treptei care a decis: vectorul T1, iar la un verdict T2 și amprentele regiunilor (§5.2) |
| verdict din T1 sau T2, de la un singur alt agent, cu confirmarea în lucru | `inherit`: vederea așteaptă confirmarea |
| `nedecis_sub_politica`, din plafonul serverului | rămâne nedecis, fără cerere nouă, cât plafonul nu urcă (§5.5) |
| `nedecis_sub_politica`, din refuzul agenților | se escaladează doar dacă agentul acesta n-a fost încă întrebat |
| `esuat` sau `nedecis_tehnic`, din lipsa dovezii | se escaladează: agentul acesta poate da dovada |
| `nedecis_tehnic`, din scanarea nereușită la T3 | rămâne nedecis, fără cerere nouă (§5.1) |
| nicio stare, `hold` sau închis doar de reputație | se escaladează |

- **`inherit` e o așteptare, nu o concluzie.** Fiecare trimite la o cerere
  concretă, stocată lângă el, fie în zbor, fie în așteptare (§5.3, §5.4). Un
  `inherit` fără cerere e o eroare, nu o
  decizie: „registrul a văzut conținutul" nu înseamnă că cineva l-a analizat.
  Când cererea se termină, tabelul se aplică din nou celor care o așteptau.
- **O închidere dată de reputație nu e un verdict.** Verdictul vine doar din
  motor (§3.6). Dacă instantaneul de reputație se schimbă și conținutul devine
  `unknown`, el se analizează ca unul nou.
- **Confirmarea primită e una singură pe conținut,** în tot parcul (§5.2). Cât e în
  zbor, ceilalți agenți așteaptă, ca la orice cerere.
- **Același `sha256` cu altă clasă de extensie e alt conținut** (§3.7). Nu
  moștenește starea celuilalt, dar serverul folosește întâi dovada pe care o are.
- **Un refuz e al agentului, nu al parcului.** `refused_policy` e un eșec al
  agentului întrebat, ca un singur agent compromis să nu poată bloca analiza
  refuzând. Dacă nu mai rămâne nimeni de întrebat, rezultatul e totuși
  `nedecis_sub_politica`: l-a oprit o politică, nu o pană, deci se numără la
  abțineri (criteriul 5), nu la eșecuri tehnice.
- **Un `hold` nu așteaptă o a doua vedere.** Când depozitul de reputație răspunde
  din nou, toate conținuturile rămase în `hold` primesc o dispoziție și trec prin
  bandă. Altfel un fișier văzut o singură dată, cât depozitul nu răspundea, ar
  rămâne nedecis pentru totdeauna.

Politica `t0-min-1` nu se schimbă. Decizia ei rămâne stocată cum a fost luată la
prima sosire (`METRICS.md` §3.7), iar ce a făcut mașina de stări se stochează
separat. Pragurile fixate pe tabelul benzii rămân deci valabile.

**Hotărât pe 13 decembrie 2026, înaintea lui v15:** un T1 identic nu ajunge ca
să confirme un verdict obținut din T2; confirmarea poartă și amprentele
regiunilor (§5.2).

---

## 6. Canalul de escaladare

Agentul inițiază mereu conexiunea, pentru mediile izolate sau conectate
intermitent. Cererile coboară pe răspunsul la heartbeat; dovezile urcă pe o rută
nouă.

### 6.1 Cererea

Răspunsul la heartbeat primește câmpul `disclosure_requests`: o listă de cel
mult 16 cereri pe răspuns.

| Câmp | Ce e |
|---|---|
| `request_id` | UUID generat de server; cheia idempotenței |
| `tier` | `T1` sau `T3`; `T2` doar dacă treapta revine pe scară (§2) |
| `sha256` | conținutul cerut |
| `client_event_id` | evenimentul prin care agentul a raportat amprenta |
| `regions` | la T2 și la confirmarea unui verdict T2: numele regiunilor (§2.3). Nu face parte din v13 |
| `confirmation` | `true` doar la o cerere de confirmare (§5.2) |

Confirmarea unui verdict T2 e o cerere `T1` cu `confirmation` și cu `regions`:
agentul trimite vectorul și amprentele regiunilor numite, nu regiunile.

`directive` rămâne pentru `reregister` și `update_ruleset`. Un agent care nu
cunoaște `disclosure_requests` îl ignoră.

Precizat pe 22 decembrie 2026:

- **Serverul repetă lista la fiecare heartbeat,** cu toate cererile deschise ale
  agentului, până vine răspunsul sau expiră. Un răspuns la heartbeat pierdut nu
  pierde deci cererea, iar un agent repornit o primește din nou.
- **Agentul ignoră o cerere pe care o are deja:** în așteptare, în calcul sau cu
  răspunsul dat. O recunoaște după `request_id`.
- **O cerere greșită scrie un singur avertisment** în jurnalul agentului, nu unul la
  fiecare heartbeat.
- **Lista nu poate strica heartbeat-ul.** Dacă lipsește, e `null` sau nu e o listă,
  agentul merge mai departe fără cereri; în ultimul caz scrie un avertisment.

### 6.2 Ce ține minte agentul

O tabelă în baza spool-ului: `client_event_id` → cale, amprentă, mărime și starea
evenimentului. Din ea agentul rezolvă cererea. **Calea nu apare niciodată în
cerere.**

Precizat pe 21 decembrie 2026, înaintea codului:

- **Doar evenimentele cu amprentă** au un rând. El se scrie în aceeași tranzacție
  cu evenimentul din coadă, iar starea se schimbă în aceeași tranzacție cu
  ștergerea lui.
- **Calea din tabelă e codată,** în aceeași formă ca în eveniment (`wire-contract.json`,
  notele lui `event_create_request`). Agentul o decodează doar local, când deschide
  fișierul. O cale care nu se poate decoda înseamnă o bază locală stricată, deci
  `agent_error`, nu `content_gone`.
- **Marcajul de trimitere** se scrie pe disc înaintea primei încercări de a trimite
  evenimentul.

| Starea | Când | Cererea e acceptată |
|---|---|---|
| `pending` | evenimentul e în coadă, fără răspuns definitiv | doar dacă are marcajul |
| `accepted` | serverul a răspuns cu 2xx | da |
| `rejected` | serverul l-a respins definitiv | nu |
| `abandoned` | agentul a renunțat la el: coada plină sau un mesaj corupt | doar dacă are marcajul |

- **De ce și `pending` sau `abandoned`:** serverul poate avea evenimentul deși
  confirmarea s-a pierdut. Un răspuns care vine după abandonare schimbă starea în
  `accepted` sau `rejected`.
- **Ce nu dovedește marcajul:** că serverul a primit ceva. Agentul poate cădea imediat
  după ce îl scrie. Protecția e perechea: `client_event_id` e un UUID aleator, iar
  cererea trebuie să numească exact amprenta lui.
- **Retenția:** cel mult 7 zile de la starea finală, în limita a 100.000 de rânduri;
  întâi se șterg cele mai vechi. Un rând `pending` nu se șterge. Agentul numără
  rândurile șterse din cauza limitei, ca un refuz să se poată explica.

### 6.3 Răspunsul

`POST /api/disclosures`:

| Treaptă | Forma | Conținutul |
|---|---|---|
| T1 | JSON | vectorul, în base64, și versiunea extractorului `pdp` (§5.2); la o confirmare cu `regions`, și amprentele lor: numele, offsetul, lungimea și SHA-256 pentru fiecare regiune |
| T2 | binar, cu metadatele în anteturi | regiunile, fiecare cu numele, offsetul și lungimea |
| T3 | binar, pe bucăți de 4 MiB, reluabil de la ultimul offset confirmat | fișierul; serverul recalculează SHA-256 la final și refuză orice nepotrivire |

La T1, corpul are:

| Câmp | Când apare | Ce e |
|---|---|---|
| `agent_id` | mereu | agentul care răspunde; trebuie să fie cel al cheii (`AUTH.md` §2) |
| `request_id` | mereu | cererea la care răspunde |
| `outcome` | mereu | rezultatul, din tabelul de mai jos |
| `vector` | doar la `ok` | vectorul, în base64 |
| `extractor_version` | doar la `ok` | versiunea extractorului (§6.3.1) |

Fiecare răspuns poartă un `outcome`:

| `outcome` | Înțeles | Ce face serverul |
|---|---|---|
| `ok` | dovada e atașată | `notat_Tk` |
| `content_gone` | fișierul nu mai există | `esuat` |
| `content_changed` | amprenta actuală nu mai e cea cerută | `esuat` |
| `content_unreadable` | fișierul există, dar nu se poate citi: e blocat sau fără drept de acces | `esuat` |
| `refused_unknown` | agentul n-a raportat amprenta sau nu mai are evenimentul (§6.2) | `esuat`, plus un avertisment în jurnal: ori serverul a cerut ceva ce nu i s-a raportat, ori cererea a venit după retenție |
| `refused_policy` | cererea trece de plafonul agentului (§6.5) | `esuat`: e întrebat următorul agent (§5.8) |
| `unsupported` | agentul nu știe să servească cererea: treapta sau `regions` nu sunt implementate în versiunea lui | `esuat`: e întrebat următorul agent |
| `agent_error` | agentul n-a putut calcula din cauza lui: baza locală, memoria, termenul de execuție sau extractorul | `esuat`: e întrebat următorul agent |

**Ordinea verificărilor pe agent** (21 decembrie 2026). Se oprește la prima care nu
trece:

1. **forma cererii,** după tabelul de mai jos. Una greșită nu primește răspuns și expiră
   (§5.4): într-un mesaj greșit nici `request_id` nu e de încredere. Câmpurile
   necunoscute se ignoră, iar în jurnal intră doar numele lor, nu și valorile;
2. **ce știe agentul să servească:** `unsupported`, fără să atingă baza sau fișierul. La
   v13, asta înseamnă `T2`, `T3` și `T1` cu `regions`;
3. **evenimentul și perechea lui cu amprenta** (§6.2): `refused_unknown`;
4. **plafonul** (§6.5): `refused_policy`. E după eveniment, ca agentul să nu spună „nu
   am voie" despre un fișier pe care nu l-a raportat;
5. **fișierul.** Dacă la cale nu mai e nimic sau e altceva decât un fișier obișnuit, de
   exemplu un director: `content_gone`. Dacă mărimea nu e cea raportată:
   `content_changed`, fără citire. Dacă nu se poate citi: `content_unreadable`. Tipul și
   mărimea se verifică din nou după deschidere, pe descriptorul din care se citește;
6. **amprenta octeților citiți.** Se citește cel mult mărimea raportată plus un octet.
   Altă amprentă sau altă mărime: `content_changed`;
7. **vectorul,** calculat din aceiași octeți (§7): `ok` sau `agent_error`.

| Câmpul | Forma corectă |
|---|---|
| `request_id`, `client_event_id` | UUID în forma canonică: 36 de caractere, cu cratime și litere mici |
| `sha256` | exact 64 de cifre hexazecimale, cu litere mici |
| `tier` | `T1`, `T2` sau `T3`; orice altă valoare e o formă greșită |
| `confirmation` | absent sau boolean |
| `regions` | absent, `null` sau o listă nevidă de șiruri |

O cerere greșită nu respectă tabelul. Una `unsupported` îl respectă, dar agentul nu știe
s-o servească.

- **Orice rezultat în afară de `ok` pleacă singur,** fără vector și fără conținut.
- **O structură necitibilă nu e un eșec.** Vectorul o spune printr-un steag (§2.1), iar
  răspunsul e `ok`.
- **Agentul nu caută alte căi.** Un fișier mutat după raportare dă `content_gone`; în
  zona supravegheată, mutarea produce un eveniment nou.
- **Rezultatul cererii nu e categoria conținutului.** `unsupported` se numără separat, ca
  eșec tehnic al cererii, iar `refused_policy` ca refuz local al politicii. Dacă alt
  agent dă dovada, conținutul poate primi totuși verdict. Categoria lui se stabilește
  abia la final, după §5.1 și `METRICS.md` §4.2.

#### 6.3.1 Versiunea extractorului

Hotărât pe 21 decembrie 2026. Trebuie să prindă tot ce poate face doi agenți cinstiți
să dea vectori diferiți (§5.2). O altă listă `mscerts`, de exemplu, poate schimba codul
semnăturii fără ca `pdp/` să se schimbe.

Forma e `schemă+cod+biblioteci`, de exemplu `1+a1b2c3d4e5f6+0f9e8d7c6b5a`:

- **schema:** primul octet al vectorului, în zecimal;
- **codul:** primele 12 cifre hexazecimale ale SHA-256 peste fișierele `.py` din `pdp/`;
- **bibliotecile:** la fel, peste fișierele instalate de `asn1crypto`, `certvalidator`,
  `mscerts`, `olefile`, `oscrypto`, `pefile`, `signify` și `typing_extensions`, adică tot
  ce importă `pdp/`, cu dependențele lor.

Cum se calculează:

- **La cod,** fișierele se iau în ordinea căii relative la rădăcina repo-ului, cu `/`.
  Fiecare intră ca: calea, NUL, lungimea, NUL, textul cu capetele de linie aduse la LF.
- **La biblioteci,** se iau în ordinea de mai sus, iar fișierele fiecăreia în ordinea căii
  din `RECORD`, cu `/`. Fiecare intră ca: numele bibliotecii, NUL, calea, NUL, lungimea,
  NUL, octeții neschimbați.
- **Ordinea căilor** e cea lexicografică a octeților lor în UTF-8. Căile și numele
  bibliotecilor intră în amprentă tot în UTF-8.
- **Lungimea** e numărul de octeți care intră, deci după normalizarea capetelor de linie,
  scris în zecimal, cu cifre ASCII.
- **`RECORD` spune doar care sunt fișierele.** Amprenta se ia din conținutul lor de pe
  disc, ca o modificare de după instalare să se vadă.
- **Nu intră** `__pycache__`, fișierele `.pyc`, directoarele `.dist-info` și ce s-a
  instalat în afara directorului de pachete.
- **Dacă lipsește un fișier, o bibliotecă sau `RECORD`,** ori `RECORD` nu se poate citi,
  nu există versiune, iar răspunsul e `agent_error`: un vector fără versiune nu se poate
  compara.
- **O calculează procesul care calculează și vectorul,** ca să descrie codul pe care l-a
  încărcat.

Versiunea de Python nu intră: agenții au 3.14, iar serverul 3.12, deci n-ar mai fi
niciodată comparabili. Că dau același vector verifică vectorii de referință, doar pe
fișierele de test. Versiunea rămâne o afirmație a agentului (§9).

### 6.4 Codurile serverului

| Cod | Înțeles | Ce face agentul |
|---|---|---|
| 200 | primit | cererea e terminată |
| 409 | deja primit | cererea e terminată |
| 410 | cerere expirată sau anulată | o abandonează |
| 422 | formă greșită | o abandonează și loghează |

Erorile temporare se reîncearcă cu backoff, dintr-o coadă persistentă, ca la
evenimente. 401, 403 și 404 înseamnă ce înseamnă la evenimente (`AUTH.md` §4):
răspunsul rămâne în coadă.

Hotărât pe 22 decembrie 2026:

- **409 are alt sens decât la înregistrare,** unde spune că `agent_id` e al altei
  mașini. Pe ruta aceasta înseamnă doar „deja primit".
- **Un răspuns greșit la o cerere cunoscută o închide imediat,** ca eșec al
  agentului, iar serverul trece la următorul. Greșit înseamnă: un `outcome` în afara
  tabelului; un vector care lipsește la `ok`, însoțește alt rezultat sau nu trece de
  decodare (§2.1); o versiune a extractorului fără forma de la §6.3.1. După 422
  agentul renunță, deci conținutul ar aștepta degeaba expirarea.
- **Dacă din corp nu se poate citi cererea,** serverul nu știe ce să închidă: tot
  422, iar cererea expiră.
- **O cerere necunoscută sau a altui agent primește 410,** ca una expirată, plus un
  avertisment în jurnalul serverului. Un cod diferit i-ar spune unui agent ce cereri
  au ceilalți.
- **Un răspuns greșit nu dă putere nouă unui agent compromis.** Își poate închide
  astfel propria cerere, dar o poate face și cu `content_gone`.

**Răspunsurile pleacă pe firul evenimentelor, înaintea lor.** Agentul verifică coada
de răspunsuri înaintea fiecărui eveniment. După o pană lungă, un răspuns pus în
spatele evenimentelor adunate ar expira. Un singur fir înseamnă același număr de
mesaje aflate simultan pe drum (`METRICS.md` §7.3).

**Fiecare rută își așteaptă singură reîncercarea** (27 decembrie 2026). După un eșec
temporar, agentul notează când mai are voie să încerce pe ruta aceea și continuă cu
cealaltă. Până atunci regula era un singur backoff pentru ambele, deci o defecțiune
doar pe ruta dovezilor putea ține pe loc evenimentele aproape 5 minute.

- **Pauza dovezilor e de cel mult 60 de secunde,** a evenimentelor de cel mult 300. O
  cerere expiră în 5 minute (§5.4), deci o pauză la fel de lungă ar pierde răspunsul
  chiar dacă ruta și-a revenit.
- **Alarma de autentificare e separată pe rută.** Altfel, un eveniment acceptat ar
  anunța drept rezolvat un refuz care continuă la dovezi.
- **Costul:** cu tot serverul căzut, un răspuns netrimis se reîncearcă de mai multe ori
  decât un eveniment, cam o dată pe minut. O rută care nu răspunde deloc ține firul cât
  termenul unei cereri HTTP, la fiecare încercare.

### 6.5 Plafonul agentului

Configurația agentului are treapta maximă pe care o acceptă și un plafon de
octeți pe cerere. Ce trece de ele primește `refused_policy`, fără conținut.
Serverul nu poate trece peste plafonul acesta.

**Cheia din configurație e `disclosure_max_tier`, iar implicit e `T0`** (hotărât pe
21 decembrie 2026). `T3` se adaugă odată cu treapta, la v14, la fel și plafonul de
octeți, care limitează doar conținutul.

| `disclosure_max_tier` | Ce face agentul la pornire |
|---|---|
| lipsește | folosește `T0` și scrie un avertisment în jurnal |
| `"T0"` sau `"T1"` | o folosește |
| orice altceva: `"T3"` înainte de v14, alt șir, `null`, un boolean, un număr | eroare de configurare, nu pornește |

- **O actualizare nu extinde singură divulgarea.** Dacă plafonul lipsește din
  configurație, agentul refuză orice treaptă peste T0. Trecerea la o treaptă mai mare
  cere o alegere scrisă în configurația acelei mașini.
- **Șablonul de configurație scrie `T1`,** explicit.
- **Înaintea unei măsurători,** configurația fiecărui endpoint se verifică. Altfel, un
  plafon uitat ar apărea la evaluare ca abținere.

O confirmare cu amprentele regiunilor (§5.2) e o dovadă fără conținut și e
permisă și sub plafonul T1: amprentele nu poartă niciun octet din fișier.
Plafonul de octeți se aplică doar conținutului, deci nu și amprentelor.
Hotărât pe 13 decembrie 2026, ca verdictele T2 să se poată extinde și într-un
parc cu plafon T1.

- **Costul declarat.** Agentul nu poate verifica dacă verdictul T2 există. Un
  server compromis poate deci cere amprentele regiunilor oricărui fișier
  raportat și poate testa ipoteze despre părți din el, puțin peste ce arată
  vectorul T1.
- **Ce îl micșorează.** Agentul refuză (`refused_policy`) o confirmare cu
  regiuni pentru un fișier de cel mult 64 KiB: într-un fișier mic, regiunile pot
  acoperi o parte mare din el. Refuzul nu costă nimic, fiindcă un astfel de
  fișier sare peste T2 (§2.3) și un server cinstit nu cere niciodată
  confirmarea. Cererea însăși arată deci un server compromis sau stricat, iar
  agentul o loghează ca avertisment.

### 6.6 Grăbirea

Răspunsul la un eveniment poartă `next_action: "request_pending"` când serverul
a pus deja o cerere pentru amprenta lui. Agentul trimite atunci imediat un
heartbeat, fără să aștepte intervalul.

Precizat pe 22 decembrie 2026:

- **Apare doar când heartbeat-ul următor chiar aduce cererea,** adică atunci când
  agentul are loc sub plafonul de la §5.4. Altfel heartbeat-ul grăbit ar fi degeaba.
- **Îl poartă și răspunsul 200 la o dovadă,** când serverul mai are cereri pentru
  agentul acela. Fără el, după primele 8, agentul ar aștepta degeaba heartbeat-ul
  obișnuit.
- **Între două heartbeat-uri trec cel puțin 2 secunde,** oricâte grăbiri vin. Doar
  pornirea unui calcul durează cam jumătate de secundă, deci 8 cereri îi dau
  agentului de lucru cel puțin 4 secunde.
- **Grăbirea nu scurtează așteptarea de după o eroare.** Un server care abia și-a
  revenit nu trebuie asaltat.
- **Orice altă valoare a lui `next_action`** înseamnă pentru agent „nimic de făcut".

### 6.7 Regulile de siguranță

- Cererea numește un eveniment și o amprentă, niciodată o cale.
- Agentul refuză o amprentă pe care n-a raportat-o. „Raportată" înseamnă că trimiterea
  evenimentului a început, iar serverul nu l-a respins definitiv (§6.2).
- Agentul trimite doar dacă amprenta actuală a fișierului e cea cerută.
- Plafonul de divulgare se impune pe agent, nu doar pe server.

Fără ele, cererea de conținut ar fi o primitivă de exfiltrare.

### 6.8 Contabilitatea

- Două canale noi în registrul de fir: dovezi fără conținut (T1) și conținut
  (T2, T3). Amprentele regiunilor de la o confirmare merg pe canalul fără
  conținut.
- Octeții de conținut intră în numărătorul divulgării, pe treaptă
  (`METRICS.md` §3.4).
- Direcția descendentă, cererile din heartbeat, se numără separat, iar
  reconcilierea agent–server (`METRICS.md` §7) se extinde la ambele canale.

Hotărât pe 22 decembrie 2026:

- **Octeții dovezilor fără conținut intră și ei în cifra de divulgare,** inclusiv
  cei ai răspunsurilor fără vector (`METRICS.md` §1.1).
- **Canalul de conținut se adaugă la v14,** odată cu T3.
- **Se numără separat:** fiecare `outcome`, cu `unsupported` despărțit de
  `refused_policy`; răspunsurile greșite; expirările; agenții opriți; confirmările;
  contradicțiile (§5.2).

### 6.9 Versiunile contractului

- **v13:** `disclosure_requests`, `POST /api/disclosures` pentru T1,
  `request_pending` și confirmarea unui verdict T1 (§5.2);
- **v14:** T3;
- **v15:** T2 și confirmarea cu amprentele regiunilor. **Nu se mai face** cât T2
  nu e pe scară (§2).

Drumul T0 → T1 → T3 e deci complet cu v14. Agentul se comite primul.

**`unsupported` există de la v13,** ca un agent rămas la v13 să poată răspunde unei
cereri T3 de la un server v14. Agenții v12 ignoră cererile, deci la ei ele doar expiră.

---

## 7. Când se calculează T1

La cerere. La prima citire agentul calculează doar amprenta. Vectorul T1 și
verificarea semnăturii se fac abia când serverul le cere, într-o a doua citire
care recalculează amprenta; dacă nu se potrivește, pleacă doar rezultatul
`content_changed`, fără vector. Amprenta și vectorul ies din aceiași octeți,
citiți o singură dată, deci vectorul descrie sigur conținutul cerut.

**Calculul rulează într-un proces separat** (hotărât pe 21 decembrie 2026), câte unul pe
cerere și unul singur odată, cu o limită de memorie și un termen de execuție. Pe un fir
al agentului, numărarea octeților oprește toate celelalte fire cât durează: la o probă
pe gazdă, un fișier de 200 MiB a blocat agentul 8,71 s, față de 0,01 s cu un proces
separat. Depășirea limitei sau a termenului dă `agent_error`.

Metoda pentru entropie e fixată la §2.1; pe endpoint se măsoară doar cât costă, cu
citirea de pe disc inclusă.

---

## 8. Scara fixă și modul adaptiv

- **Scara fixă** T0 → T1 → T3 e modul implementat întâi. E o cascadă cu abținere,
  artă anterioară.
- **Modul adaptiv** e a treia valoare a politicii, pe același drum de cod: la T2,
  serverul cere regiunea cu cel mai mare câștig pe octet, unde câștigul e suma
  ponderilor pozitive neevaluate pe care regiunea le face evaluabile, iar costul e
  dimensiunea ei, citită din `headers`, cerută prima. Se construiește doar dacă
  rămâne timp; comparația cu scara fixă e pre-înregistrată. Alege între regiuni
  T2, deci cere întâi ca T2 să revină pe scară (§2).

---

## 9. Modelul de amenințări

| Amenințarea | Ce spune protocolul |
|---|---|
| agentul compromis | pe endpoint-ul lui, PDP nu protejează nimic. Poate minți la T1 și T2, deci verdictele obținute doar din ele nu se extind singure la parc (§5.2) |
| serverul compromis | poate cere doar amprentele raportate și doar până la plafonul agentului (§6.7); primește tot ce politica agentului permite |
| evaziunea la T1 | la `α = 1` nu se închide `nedetectat` cât timp un indicator neevaluat ar putea trece pragul. Sub relaxare, un audit aleator ε (de exemplu 1% din închiderile sub T3 urcă oricum la T3) dă o margine. Evaziunea față de motor însuși ține de calitatea lui, nu de protocol |
| confidențialitatea lui T1 | vectorul nu permite reconstruirea conținutului, dar identifică fișierul aproape ca o amprentă; se testează la evaluare |
| mostrele de pe server | stocate criptat, fără drept de execuție; retenția se declară |
| transportul | fără TLS, ce refuză PDP să divulge serverului e divulgat rețelei. TLS e obligatoriu înaintea primului octet T3, nu înaintea lui T1 |
| inundarea | un plafon de cereri deschise pe agent, în politică (§5.4); ce trece de el așteaptă, iar câte așteaptă se vede. Până la 22 decembrie 2026 depășirea era eșec tehnic |

---

## 10. Limitele declarate

- Semnăturile prin catalog nu se verifică; binarele de sistem semnate așa nu
  primesc indicatorul de semnătură.
- Regiunile T2 nu sunt verificabile de server; un arbore Merkle peste fișier ar
  face T2 verificabil și rămâne extensie.
- Pe `html`, `lnk` și `jar`, corpusul nu are fișiere benigne care să escaladeze,
  deci alarmele nu se pot măsura acolo.
- Configurările text și imaginile de disc primesc doar partea generală a
  vectorului.
- Reevaluarea la un ruleset nou (§5.7) se proiectează și se testează, dar nu se
  măsoară: în evaluare rulesetul e înghețat.
- Plafonul de divulgare pe director, filtrul Bloom pe agent și cadența
  heartbeat-ului condusă de bandă rămân extensii.
