# Elliptikus Görbe Kriptográfia (ECC / ECDSA) és Proof-of-Work Blokklánc

Ez a dokumentáció a projekt felépítését, a mögötte álló kriptográfiai algoritmusokat, valamint a **valósághű Proof-of-Work blokklánc működési elvét** (256 bites `target`, dinamikus nehézségállítás, Merkle-fa) magyarázza el részletesen. A rendszer kizárólag a Python standard könyvtárára (`hashlib`, `secrets`, `json`, `time`) épül.

---

## 1. Projekt felépítése

1. **`curve.py`** – Véges prímtéren értelmezett elliptikus görbe (`EllipticCurve`) és pontműveletek (`Point`).
2. **`ecdsa.py`** – `secp256k1` görbe paraméterei, kulcsgenerálás (`generate_keypair`), digitális aláírás (`sign`) és ellenőrzés (`verify`).
3. **`blockchain.py`** – Időbélyeggel ellátott, aláírt tranzakció (`Transaction`), Merkle-fával és 256 bites célértékkel dolgozó blokk (`Block`), valamint dinamikus nehézségállítású blokklánc (`Blockchain`).
4. **`main.py`** – Átfogó teszt- és demonstrációs szkript.

---

## 2. Elliptikus Görbe Matematika (`curve.py`)

### 2.1. Véges test aritmetika és a görbe egyenlete (`EllipticCurve`)

Az elliptikus görbét egy $p$ prímszám által meghatározott véges testen ($\mathbb{F}_p$) definiáljuk, ahol minden művelet modulo $p$ történik:

$$y^2 \equiv x^3 + ax + b \pmod p$$

Az `EllipticCurve(a, b, p)` osztály eltárolja a paramétereket, és az `is_on_curve(x, y)` metódussal ellenőrzi, hogy egy pont illeszkedik-e a görbére. A végtelen távoli pontot (a csoport neutrális elemét, $\infty$) a `(None, None)` koordinátapár jelöli.

### 2.2. Pontösszeadás és pontduplázás (`Point.__add__`)

A `Point(curve, x, y)` konstruktora az `is_on_curve` metódussal ellenőrzi a pont érvényességét (különben `ValueError`-t dob). Két pont ($P = (x_1, y_1)$ és $Q = (x_2, y_2)$) összeadásának esetei:

1. **Neutrális elem:** $\infty + Q = Q$ és $P + \infty = P$.
2. **Inverz pontok:** ha $x_1 = x_2$ és $y_1 + y_2 \equiv 0 \pmod p$, akkor $P + (-P) = \infty$.
3. **Pontduplázás ($P = Q$):** az érintő meredeksége:
   $$\lambda = (3x_1^2 + a) \cdot (2y_1)^{-1} \pmod p$$
4. **Különböző pontok összeadása ($P \neq Q$):** a szelő meredeksége:
   $$\lambda = (y_2 - y_1) \cdot (x_2 - x_1)^{-1} \pmod p$$

A moduláris osztáshoz a Python beépített `pow(nevező, -1, p)` függvényét használjuk. Az eredmény pont koordinátái mindkét esetben:

$$x_3 = (\lambda^2 - x_1 - x_2) \pmod p$$
$$y_3 = (\lambda(x_1 - x_3) - y_1) \pmod p$$

### 2.3. Skalárszorzás – Double-and-Add (`Point.__rmul__`)

A $k \cdot P$ műveletet a **Double-and-Add** algoritmus számítja ki $O(\log k)$ lépésben:
- A `result` kezdőértéke $\infty$, az `addend` kezdőértéke $P$.
- Amíg $k > 0$: ha $k$ legalsó bitje `1` (`k & 1`), hozzáadjuk `addend`-et `result`-hoz; majd megduplázzuk `addend`-et (`addend + addend`) és eltoljuk $k$-t eggyel jobbra (`k >>= 1`).

Míg $Q = k \cdot P$ gyorsan kiszámítható, fordítva — $P$ és $Q$ ismeretében meghatározni $k$-t — az **Elliptikus Görbe Diszkrét Logaritmus Probléma (ECDLP)**, amely számításilag megoldhatatlan 256 bites görbéken.

---

## 3. ECDSA Digitális Aláírás (`ecdsa.py`)

A modul a szabványos `secp256k1` görbét használja ($y^2 \equiv x^3 + 7 \pmod P$, $G$ generátorpont, $N$ prím csoportrend).

### 3.1. Kulcspár generálása (`generate_keypair`)

- **Privát kulcs ($d$):** kriptográfiailag biztonságos véletlen egész az $[1, N - 1]$ tartományból (`secrets.randbelow(N - 1) + 1`).
- **Publikus kulcs ($Q$):** $Q = d \cdot G$.

### 3.2. Aláírás készítése (`sign`)

1. Az üzenetből SHA-256 lenyomatot képzünk egész számként: $z = \text{SHA-256}(\text{message})$.
2. Véletlen egyszer használatos $k \in [1, N - 1]$ kulcsot generálunk.
3. Kiszámítjuk $R = k \cdot G$ pontot, majd $r = R_x \bmod N$ (ha $r = 0$, új $k$ kell).
4. Kiszámítjuk:
   $$s = k^{-1} \cdot (z + r \cdot d) \pmod N$$
   (ha $s = 0$, új $k$ kell).
5. Visszatérési érték az $(r, s)$ számpár.

### 3.3. Aláírás ellenőrzése (`verify`)

1. Ellenőrizzük, hogy $1 \le r < N$ és $1 \le s < N$.
2. Kiszámítjuk: $z = \text{SHA-256}(\text{message})$, $w = s^{-1} \pmod N$, $u_1 = (z \cdot w) \bmod N$, $u_2 = (r \cdot w) \bmod N$.
3. Kiszámítjuk az ellenőrző pontot: $X = u_1 \cdot G + u_2 \cdot Q$.
4. Az aláírás akkor érvényes, ha $X \neq \infty$ és $X_x \bmod N = r$.

**Levezetés:** mivel $Q = d \cdot G$ és $s \equiv k^{-1}(z + rd) \pmod N$, ezért $w(z + rd) \equiv k \pmod N$:

$$X = (zw)G + (rw)(dG) = w(z + rd)G = kG = R \implies X_x \bmod N = r$$

---

## 4. Hogyan és miért működik a Blokklánc? (`blockchain.py`)

### 4.1. Tranzakciók és időbélyeg (`Transaction`)

Egy tranzakció a `sender`, `recipient`, `amount`, `timestamp` és `signature` mezőket tárolja:
- **Időbélyeg (`timestamp`):** alapértelmezetten `time.time()`, és bekerül az aláírandó `_payload()` JSON-be. Ennek köszönhetően ha Alice kétszer egymás után ugyanakkora összeget utal Bobnak, a két tranzakció payloadja és digitális aláírása is eltérő lesz (így megkülönböztethetők, és nem keverhetők össze).
- **Érvényesség (`is_valid`):** csak akkor `True`, ha van aláírás, `amount > 0`, `sender != recipient` (önmagának ne lehessen utalni), és az `ecdsa.verify` igazolja az aláírást.

### 4.2. A Merkle-fa (`Block.calculate_merkle_root`)

A valódi blokkláncokban (pl. Bitcoin) a blokk fejléce nem a teljes nyers tranzakciós listát hasheli össze minden egyes `nonce` próbálkozásnál, hanem egy **Merkle-fa** (hash-fa) gyökerét, a `merkle_root`-ot tárolja:

```text
                merkle_root = SHA256(H12 + H33)
                       /               \
          H12 = SHA256(H1 + H2)    H33 = SHA256(H3 + H3)
             /           \                /        \
        H1 = H(tx1)   H2 = H(tx2)    H3 = H(tx3)  (duplikálva)
```

Működése:
1. Üres tranzakciólista (pl. genezis blokk) esetén a `merkle_root` értéke `"0" * 64`.
2. Minden tranzakcióból (az aláírását is beleértve) SHA-256 hash-t képzünk — ezek a fa levelei.
3. Ha az aktuális szinten páratlan számú hash van, az utolsó elemet megduplázzuk.
4. A hash-eket párosával összefűzzük és újra SHA-256-tal hasheljük, amíg egyetlen 64 karakteres gyökér-hash (`merkle_root`) nem marad.

**Miért jó ez?**
- **Teljes érzékenység:** egyetlen tranzakció egyetlen bájtjának (pl. összeg vagy aláírás) megváltoztatása megváltoztatja a levél hash-ét, ami felfelé haladva megváltoztatja a `merkle_root`-ot és a blokk hash-ét is.
- **Hatékony bányászat:** a `mine_block()` során csak a kis méretű blokkfejlécet (`index`, `timestamp`, `merkle_root`, `previous_hash`, `target`, `nonce`) kell hashelni, függetlenül attól, hogy 2 vagy 2000 tranzakció van a blokkban.

### 4.3. Láncolás (`previous_hash`) és SHA-256 lavina-effektus

Minden blokk tartalmazza az előző blokk SHA-256 hash-ét (`previous_hash`):

```text
+-----------------------+      +-----------------------+      +-----------------------+
| Blokk 0 (Genezis)     |      | Blokk 1               |      | Blokk 2               |
| prev_hash: 0000...000 | <--- | prev_hash: 0000a4...  | <--- | prev_hash: 00009c...  |
| merkle_root: 0000...  |      | merkle_root: 8f31...  |      | merkle_root: c419...  |
| hash: 0000a4...       |      | hash: 00009c...       |      | hash: 00007b...       |
+-----------------------+      +-----------------------+      +-----------------------+
```

Ha valaki utólag módosít egy régi blokkot, annak megváltozik a hash-e, így a következő blokk `previous_hash` hivatkozása azonnal érvénytelenné válik.

### 4.4. 256 bites `target` alapú Proof-of-Work (`Block.mine_block`)

A valóságban a bányászat nem szöveges `"000..."` prefix-ellenőrzéssel működik, hanem egy **256 bites egész szám** összehasonlításával. A SHA-256 kimenete egy 256 bites szám a $[0, 2^{256} - 1]$ tartományban. A bányászat matematikai feltétele:

$$\text{int}(\text{hash}, 16) < \text{target}$$

A kezdeti célérték a `difficulty_bits` paraméterből adódik:

$$\text{target} = 2^{256 - \text{difficulty\_bits}}$$

- Minél **kisebb** a `target`, annál szűkebb az elfogadható tartomány, tehát annál **nehezebb** a bányászat (átlagosan $2^{\text{difficulty\_bits}}$ próbálkozás kell).
- **Miért jobb a `target`, mint a `"0" * difficulty`?** Egy extra hexadecimális nulla mindig durva, 16-szoros ugrást jelentene a nehézségben. A 256 bites `target` ezzel szemben tetszőlegesen finom arányban (pl. 1,2-szeresére vagy 0,8-szorosára) állítható.
- A `target` maga is része a `calculate_hash()` bemenetének, így utólag senki nem írhatja át egy blokk `target` mezőjét könnyebb értékre anélkül, hogy meg ne törné a blokk hash-ét.

### 4.5. Dinamikus nehézségállítás (`Blockchain.adjust_difficulty`)

A blokklánc célja, hogy a blokkok megközelítőleg állandó időközönként (`target_block_time`, pl. 0,5 mp) készüljenek el, függetlenül attól, mennyire gyors hardveren fut a bányászat:
- Minden `adjustment_interval`-adik (pl. 3.) kibányászott blokk után a rendszer megméri az utolsó $N$ blokk közötti ténylegesen eltelt időt (`actual_time`) és összehasonlítja az elvárt idővel (`expected_time = target_block_time * adjustment_interval`).
- Kiszámítja az arányt: `ratio = actual_time / expected_time`.
  - Ha a bányászat **túl gyors** volt (`ratio < 1`), a `target` **csökken** (nehezebb lesz a bányászat).
  - Ha a bányászat **túl lassú** volt (`ratio > 1`), a `target` **nő** (könnyebb lesz a bányászat).
- A szélsőséges kilengések elkerülésére a `ratio` értéke a `[0.25, 4.0]` intervallumra van korlátozva (pontosan úgy, mint a Bitcoin protokollban).

### 4.6. Teljes lánc validálása (`Blockchain.is_chain_valid`)

A validátor minden blokkra (az 1. blokktól a lánc végéig) 5 feltételt ellenőriz:
1. **Tranzakciók hitelessége:** `all(tx.is_valid() for tx in current.transactions)` — érvényes ECDSA aláírás, pozitív összeg, `sender != recipient`.
2. **Merkle-fa sértetlensége:** `current.merkle_root == current.calculate_merkle_root()` — a tranzakciók pontosan azt a Merkle-gyökeret adják, ami a fejlécben szerepel.
3. **Blokkfejléc sértetlensége:** `current.hash == current.calculate_hash()` — sem az index, sem az időbélyeg, sem a `merkle_root`, sem a `previous_hash`, sem a `target`, sem a `nonce` nem változott meg.
4. **Proof-of-Work érvényessége:** `int(current.hash, 16) < current.target` — a blokk teljesíti a saját célértékét.
5. **Láncolás folytonossága:** `current.previous_hash == previous.hash`.

---

## 5. Tesztek és futtatás (`main.py`)

A `main.py` 5 részben ellenőrzi a rendszert:
1. **Kis elliptikus görbe ($y^2 \equiv x^3 + 2x + 2 \pmod{17}$):** görbén kívüli pont elutasítása, `2P`, `3P`, `P + (-P) = ∞`, `19P = ∞`.
2. **ECDSA (`secp256k1`):** eredeti üzenet elfogadása, módosított üzenet és idegen kulcs elutasítása.
3. **Érvénytelen tranzakciók és időbélyeg:** aláíratlan, idegen kulccsal aláírt, negatív összegű és önmagának küldött tranzakciók elutasítása; eltérő időbélyegű azonos utalások eltérő aláírásának ellenőrzése.
4. **Többblokkos lánc, Merkle-fa és dinamikus nehézségállítás:** 4 új blokk kibányászása, bányászati idők, `target` változás és `merkle_root` kiírása, `is_chain_valid() == True`.
5. **5 blokklánc elleni támadás** (mindegyiknél `is_chain_valid() == False`):
   - *1. támadás:* tranzakció összegének utólagos módosítása.
   - *2. támadás:* összeg módosítása + Merkle-root és a teljes lánc újrabányászása (ECDSA elkapja).
   - *3. támadás:* `merkle_root` meghamisítása és a lánc újrabányászása (`calculate_merkle_root()` elkapja).
   - *4. támadás:* `target` hamisítása könnyebb értékre (`calculate_hash()` elkapja).
   - *5. támadás:* Proof-of-Work megkerülése (`int(hash, 16) >= target`).

Futtatás a projekt `.venv` környezetében:

```powershell
.\.venv\Scripts\python.exe main.py
```
