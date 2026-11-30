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

**Stadiul** (30 noiembrie 2026). Regulile au fost hotărâte pe hârtie, în Etapa
3, înainte de orice cod. Livrate sunt doar T0 și banda minimă de la T0
(`METRICS.md` §3.5–§3.7). Motorul, treptele T1–T3, mașina de stări și canalul
de escaladare sunt definite aici și neimplementate. Contractul de fir rămâne
v12 până la prima implementare (§6.9).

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
| banda de la T0 | se închide aici sau urcă? | `close_verdict` (§5.2), `close_threat`, `close_known`, `escalate`, `inherit`, `hold` | livrat fără `close_verdict` (`METRICS.md` §3.7) |
| starea pe hash | unde e conținutul pe scară? | §5.1 | definit |
| verdictul motorului | ce spune analiza? | `malițios`, `nedetectat`, `analysis_failed` | definit |
| categoria de evaluare | protocolul a spus la fel ca oracolul? | `acord`, `ratare`, `alarmă`, `abținere`, `eșec tehnic` | definit (`METRICS.md` §4.2) |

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

### 2.1 Vectorul T1

- **Formatul se recunoaște după conținut,** din primii octeți, nu după extensie.
  Extensia e deja pe server de la T0, din cale; nepotrivirea lor e un steag în
  vector.
- **Dimensiune fixă pe familie, cel mult 128 B, țintă ~100 B.** Dacă un vector
  depășește plafonul, se taie câmpuri; plafonul nu se mută.
- **Fără șiruri și fără căi.** Doar valori agregate sau cuantificate, cu domeniu
  mărginit. Categoriile de importuri și clasele de tokeni se trimit ca numere,
  nu ca nume.
- **Un fișier `too_large` nu primește T1.**

| Partea | Câmpuri | Octeți |
|---|---|---|
| antet | versiunea schemei, formatul, steaguri (nepotrivire de extensie, fișier trunchiat) | 3 |
| generală, orice fișier | entropie cuantificată, proporția de octeți nuli și tipăribili, histogramă pe 16 clase | 19 |
| PE | secțiuni și entropiile lor (minim, maxim, medie), steaguri de anomalie, imphash, numărul de importuri, categorii de importuri ca bitmap (injectare, rețea, criptare, anti-depanare, persistență), dimensiunea overlay-ului, semnătura (§2.2) | ~30 |
| scripturi (`ps1`, `bat`, `cmd`, `vbs`, `js`, `hta`, `wsf`, `py`) | apariții pe ~12 clase de tokeni (codare, descărcare, execuție dinamică, ofuscare …), plafonate; lungimea celei mai lungi linii; proporția de caractere non-ASCII | ~15 |
| `lnk` | tipul țintei, steaguri pentru argumente și interpretor, lungimea argumentelor | ~5 |
| `html` | numărul de scripturi, iframe-uri, blocuri codate, formulare, trimiteri externe | ~5 |
| `msi` (OLE) | numărul de fluxuri, acțiunile personalizate pe tipuri (bitmap), PE-uri încorporate, semnătura | ~5 |
| arhive (`zip`, `jar`, `msix`) | numărul de intrări, raportul de compresie, steaguri (manifest, clase Java, arhivă în arhivă, executabil înăuntru, criptare) | ~3 |

Un vector poartă antetul, partea generală și **un singur** bloc de familie. Cel
mai mare, cu blocul PE, are în jur de 52 de octeți. Lista finală a câmpurilor și
dimensiunea măsurată se fixează la implementare; regulile de mai sus nu.

Ce nu are bloc propriu primește doar partea generală (§10).

### 2.2 Semnătura Authenticode

Serverul nu poate verifica o semnătură din regiuni: hash-ul ei acoperă tot
fișierul. Agentul o verifică local, cu API-ul Windows, și pune rezultatul în
vector, în câțiva biți.

- **Doar semnăturile încorporate în fișier.** Semnătura prin catalog depinde de
  mașină, nu de conținut, iar oracolul e doar conținut (§3.6).
- **Politică fixă, fără verificarea revocării online.** Același fișier trebuie
  să dea același rezultat pe agent și acolo unde rulează oracolul.
- **E o afirmație a agentului,** nu o dovadă verificată (§9).

### 2.3 Regiunile T2

Serverul cere regiunile **după nume**; agentul le rezolvă în offseturi și trimite
fiecare regiune cu numele, offsetul și lungimea ei.

| Familia | Regiunile |
|---|---|
| PE | `headers`, `imports`, `resources` (plafonat), `entry_head`, `overlay_head`, `certificate` |
| `msi` (OLE) | directorul OLE și fluxul tabelei de acțiuni personalizate |
| arhive | directorul central |
| restul | `head`, `tail` |

- **Plafonul pe cerere** e 64 KiB, fixat în politică.
- **Un fișier de cel mult 64 KiB sare peste T2** și merge direct la T3: regiunile
  ar costa aproape cât fișierul.

### 2.4 Regula de putere

O treaptă există doar dacă schimbă, pe corpus, decizia celei de dinainte. Se
verifică offline, cu oracolul și vectorii calculați pe gazdă, înaintea codului
de protocol. O treaptă fără putere se scoate din scara implicită și se
raportează; nu e un eșec, e un rezultat.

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

Fiecare indicator își declară **cea mai îngustă** dovadă care îi ajunge. O regulă
YARA fără regiune declarată în `meta:` contează ca dovadă T3.

### 3.2 Scorul și verdictul

Scorul e suma ponderilor indicatorilor aprinși. Cu tot fișierul, verdictul e
`malițios` dacă scorul atinge pragul `θ`, altfel `nedetectat`. Un fișier pe care
motorul nu-l poate analiza primește `analysis_failed`.

### 3.3 Intervalul

Cu dovadă parțială, indicatorii evaluați își dau valoarea, iar cei neevaluați
pot fi încă 0 sau 1:

- **marginea de jos** = scorul evaluat + suma ponderilor **negative** neevaluate;
- **marginea de sus** = scorul evaluat + suma ponderilor **pozitive** neevaluate.

Cu dovada întreagă, marginile coincid și dau exact scorul oracolului: un fișier
închis numai când tot intervalul e de aceeași parte a pragului primește, prin
construcție, verdictul oracolului.

### 3.4 Ponderile și pragul

Se fixează de mână, înainte de rulare, din literatură și din regulile publice,
și se pre-înregistrează odată cu motorul. Nu se învață pe corpus: ar fi date
privite înaintea testului. Calitatea lor nu poartă afirmația lucrării; rata de
detecție față de etichete rămâne context (`METRICS.md` §5).

### 3.5 Invarianța de regiune

Pentru fiecare indicator, un test: valoarea lui pe reconstrucția rară, cu
regiunile pe care le declară, e egală cu valoarea pe fișierul întreg. Un
indicator care citește în afara regiunii declarate ar strica garanția de la
§3.3 fără să se vadă.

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
  nu se scrie pe corpusul de evaluare.
- **Cheia verdictului** e `(sha256, versiune_motor, amprenta_rulesetului,
  treaptă_de_dovadă)`.
- **Se pre-înregistrează** înaintea oricărei rulări de protocol, în
  `edr-server/measurements/`: versiunea motorului, amprenta rulesetului și
  verdictul pe fiecare hash din manifest.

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
  (`CORPUS.md` §5.4).
- **`t0-min-1-strict`** se raportează alături, ca singurul punct cu divergență
  zero prin construcție, la toate treptele.

Criteriile 2 și 5 se judecă la același punct: octeții sunt sub always-upload și
abținerile sub 10%? Punctele cu `α < 1` se raportează ca frontieră, nu ca
afirmație.

### 4.4 Sărirea treptelor

Serverul cere treapta următoare doar dacă ea poate evalua cel puțin un indicator
încă neevaluat care schimbă marginea. Altfel o sare: dacă singurii indicatori
rămași cer tot fișierul, se trece direct la T3. Scara rămâne fixă ca ordine, nu
ca drum (§8).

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

Starea e pe **conținut**, una pentru tot parcul. Fiecare eveniment care poartă
amprenta primește la final starea ei.

| Starea | Înțeles |
|---|---|
| `dispus_T0` | banda de la T0 a decis |
| `cerut_Tk` | o cerere pentru treapta `k` e în zbor |
| `notat_Tk` | dovada treptei `k` a sosit și intervalul e recalculat |
| `inchis` | verdict, cu treapta la care s-a obținut |
| `esuat` | cererea curentă a eșuat (agent offline, expirare, `content_gone`, `content_changed`) |
| `nedecis_tehnic` | niciun agent nu mai poate da dovada |
| `nedecis_sub_politica` | plafonul de divulgare e atins și intervalul traversează încă pragul |

| Din | În | Când |
|---|---|---|
| `dispus_T0` | `inchis` | banda închide la T0 |
| `dispus_T0` | `cerut_Tk` | banda escaladează |
| `cerut_Tk` | `notat_Tk` | dovada a sosit |
| `cerut_Tk` | `esuat` | eșec al agentului întrebat |
| `esuat` | `cerut_Tk` | mai există un agent care a raportat amprenta |
| `esuat` | `nedecis_tehnic` | nu mai există niciunul |
| `notat_Tk` | `inchis` | intervalul nu mai traversează pragul (§4.1) |
| `notat_Tk` | `cerut_Tk` | o treaptă următoare utilă (§4.4) |
| `notat_Tk` | `nedecis_sub_politica` | plafonul e atins |

**Abținerea** din criteriul 5 e doar `nedecis_sub_politica`. Eșecurile tehnice
au categoria lor (`METRICS.md` §4.2) și nu se adună la abțineri.

### 5.2 Memoria verdictelor

Un verdict obținut închide la T0 vederile următoare ale aceluiași conținut, prin
rândul de bandă `close_verdict`, verificat înaintea dispoziției:

- un verdict din dovadă **T3** închide pe orice agent;
- un verdict obținut doar din **T1 sau T2** închide doar pe agentul care a dat
  dovada; ceilalți își trimit propriul T1. Când un al doilea agent trimite
  aceeași dovadă, verdictul se extinde la tot parcul.

Motivul e §9: un agent compromis poate minți la T1 sau T2, iar fără regula
aceasta un singur endpoint ar putea închide o amprentă pe toate celelalte.

### 5.3 Pe cine întreabă serverul

Dintre agenții care au raportat amprenta (registrul de prevalență,
`METRICS.md` §3.6), pe cel online cu vederea cea mai recentă. La eșec, pe
următorul, în ordinea recenței.

### 5.4 Expirarea

O cerere expiră după un număr fix de intervale de heartbeat, declarat în
politică (de exemplu 3). Expirarea e eșec al agentului întrebat, nu abținere.

### 5.5 Plafonul de divulgare

Treapta maximă permisă de politică: `T1`, `T2` sau `T3`, una pe toată politica.
Un plafon pe director rămâne extensie (§10).

### 5.6 Ce se stochează

Patru tabele lângă evenimente: starea pe hash, cererile de divulgare, dovezile
primite (vectorii, regiunile, fișierul T3, criptat) și verdictele, imuabile, cu
cheia de la §3.6. O singură cerere în zbor pe amprentă e impusă de bază, nu doar
de cod: doi agenți care raportează aceeași amprentă în aceeași secundă produc o
singură cerere; celelalte vederi primesc `inherit`.

### 5.7 Un ruleset nou

Verdictele se recalculează din dovezile stocate. Dacă intervalul nou traversează
pragul, amprenta se redeschide și cere treapta lipsă, cu un plafon de cereri pe
minut.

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
| `tier` | `T1`, `T2` sau `T3` |
| `sha256` | conținutul cerut |
| `client_event_id` | evenimentul prin care agentul a raportat amprenta |
| `regions` | doar la T2: numele regiunilor (§2.3) |

`directive` rămâne pentru `reregister` și `update_ruleset`. Un agent care nu
cunoaște `disclosure_requests` îl ignoră.

### 6.2 Ce ține minte agentul

O tabelă în baza spool-ului: `client_event_id` → cale și amprentă, cu retenție
mărginită (de exemplu 7 zile). Din ea agentul rezolvă cererea. **Calea nu apare
niciodată în cerere.**

### 6.3 Răspunsul

`POST /api/disclosures`:

| Treaptă | Forma | Conținutul |
|---|---|---|
| T1 | JSON | vectorul, în base64 |
| T2 | binar, cu metadatele în anteturi | regiunile, fiecare cu numele, offsetul și lungimea |
| T3 | binar, pe bucăți de 4 MiB, reluabil de la ultimul offset confirmat | fișierul; serverul recalculează SHA-256 la final și refuză orice nepotrivire |

Fiecare răspuns poartă un `outcome`:

| `outcome` | Înțeles | Ce face serverul |
|---|---|---|
| `ok` | dovada e atașată | `notat_Tk` |
| `content_gone` | fișierul nu mai există | `esuat` |
| `content_changed` | amprenta actuală nu mai e cea cerută | `esuat` |
| `refused_unknown` | agentul n-a raportat amprenta | `esuat`, plus un avertisment în jurnal: serverul a cerut ceva ce nu i s-a raportat |
| `refused_policy` | cererea trece de plafonul agentului (§6.5) | `nedecis_sub_politica` |

### 6.4 Codurile serverului

| Cod | Înțeles | Ce face agentul |
|---|---|---|
| 200 | primit | cererea e terminată |
| 409 | deja primit | cererea e terminată |
| 410 | cerere expirată sau anulată | o abandonează |
| 422 | formă greșită | o abandonează și loghează |

Erorile temporare se reîncearcă cu backoff, dintr-o coadă persistentă, ca la
evenimente.

### 6.5 Plafonul agentului

Configurația agentului are treapta maximă pe care o acceptă și un plafon de
octeți pe cerere. Ce trece de ele primește `refused_policy`, fără conținut.
Serverul nu poate trece peste plafonul acesta.

### 6.6 Grăbirea

Răspunsul la un eveniment poartă `next_action: "request_pending"` când serverul
a pus deja o cerere pentru amprenta lui. Agentul trimite atunci imediat un
heartbeat, fără să aștepte intervalul.

### 6.7 Regulile de siguranță

- Cererea numește un eveniment și o amprentă, niciodată o cale.
- Agentul refuză o amprentă pe care n-a raportat-o.
- Agentul trimite doar dacă amprenta actuală a fișierului e cea cerută.
- Plafonul de divulgare se impune pe agent, nu doar pe server.

Fără ele, cererea de conținut ar fi o primitivă de exfiltrare.

### 6.8 Contabilitatea

- Două canale noi în registrul de fir: dovezi fără conținut (T1) și conținut
  (T2, T3).
- Octeții de conținut intră în numărătorul divulgării, pe treaptă
  (`METRICS.md` §3.4).
- Direcția descendentă, cererile din heartbeat, se numără separat, iar
  reconcilierea agent–server (`METRICS.md` §7) se extinde la ambele canale.

### 6.9 Versiunile contractului

- **v13:** `disclosure_requests`, `POST /api/disclosures` pentru T1,
  `request_pending`;
- **v14:** T3;
- **v15:** T2.

Drumul T0 → T1 → T3 există astfel înaintea lui T2. Agentul se comite primul.

---

## 7. Când se calculează T1

La cerere. La prima citire agentul calculează doar amprenta. Vectorul T1 și
verificarea semnăturii se fac abia când serverul le cere, într-o a doua citire
care recalculează amprenta; dacă nu se potrivește, răspunsul e `content_changed`
și nu pleacă nimic. Metoda pentru entropie (256 de clase, 16 clase sau eșantion)
se alege măsurând pe un endpoint, cu citirea de pe disc inclusă.

---

## 8. Scara fixă și modul adaptiv

- **Scara fixă** T0 → T1 → T2 → T3, cu sărirea treptelor inutile (§4.4), e
  modul implementat întâi. E o cascadă cu abținere, artă anterioară.
- **Modul adaptiv** e a treia valoare a politicii, pe același drum de cod: la T2,
  serverul cere regiunea cu cel mai mare câștig pe octet, unde câștigul e suma
  ponderilor pozitive neevaluate pe care regiunea le face evaluabile, iar costul e
  dimensiunea ei, citită din `headers`, cerută prima. Se construiește doar dacă
  rămâne timp; comparația cu scara fixă e pre-înregistrată.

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
| inundarea | un plafon de cereri deschise pe agent, în politică; depășirea e eșec tehnic, vizibil |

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
