# Elliptikus Görbe Kriptográfia (ECC / ECDSA) és Proof-of-Work Blokklánc

Ez a dokumentáció a projekt felépítését, a mögötte álló kriptográfiai algoritmusokat, valamint a **Proof-of-Work blokklánc működési elvét** (Coinbase jutalom, egyenleg-ellenőrzés, 256 bites `target`, Merkle-fa, Nakamoto-konszenzus) magyarázza el. A rendszer kizárólag a Python standard könyvtárára (`hashlib`, `secrets`, `json`, `time`) épül.

---

## 1. Projekt felépítése

1. **`curve.py`** – Véges prímtéren értelmezett nem-szinguláris elliptikus görbe (`EllipticCurve`) és pontműveletek (`Point`).
2. **`ecdsa.py`** – `secp256k1` görbe paraméterei, kulcsgenerálás (`generate_keypair`), digitális aláírás (`sign`) és ellenőrzés (`verify`).
3. **`blockchain.py`** – Tranzakciók (`Transaction`, beleértve a Coinbase jutalmat), Merkle-fával és 256 bites célértékkel dolgozó blokk (`Block`), valamint egyenleg-követéssel és láncválasztással (`resolve_conflicts`) ellátott blokklánc (`Blockchain`).
4. **`main.py`** – Átfogó teszt- és demonstrációs szkript.

---

## 2. Elliptikus Görbe Matematika (`curve.py`)

### 2.1. Véges test aritmetika és nem-szingularitás (`EllipticCurve`)

Az elliptikus görbét egy $p > 3$ prímszám által meghatározott véges testen ($\mathbb{F}_p$) definiáljuk:

$$y^2 \equiv x^3 + ax + b \pmod p$$

Az `EllipticCurve(a, b, p)` konstruktora ellenőrzi, hogy:
- $p > 3$, valamint
- a görbe **nem szinguláris**, azaz minden pontban egyértelmű az érintő:

$$4a^3 + 27b^2 \not\equiv 0 \pmod p$$

Ha bármelyik feltétel sérül, `ValueError` kivételt dob. Az `is_on_curve(x, y)` metódus ellenőrzi, hogy egy pont illeszkedik-e a görbére; a végtelen távoli pontot ($\infty$) a `(None, None)` koordinátapár jelöli.

### 2.2. Pontösszeadás és pontduplázás (`Point.__add__`)

A `Point(curve, x, y)` konstruktora az `is_on_curve` metódussal ellenőrzi a pont érvényességét. Két pont ($P = (x_1, y_1)$ és $Q = (x_2, y_2)$) összeadása:

1. **Neutrális elem:** $\infty + Q = Q$ és $P + \infty = P$.
2. **Inverz pontok:** ha $x_1 = x_2$ és $y_1 + y_2 \equiv 0 \pmod p$, akkor $P + (-P) = \infty$. (Ez kezeli az $y_1 = 0 \Rightarrow 2P = \infty$ esetet is.)
3. **Pontduplázás ($P = Q$):**
   $$\lambda = (3x_1^2 + a) \cdot (2y_1)^{-1} \pmod p$$
4. **Pontösszeadás ($P \neq Q$):**
   $$\lambda = (y_2 - y_1) \cdot (x_2 - x_1)^{-1} \pmod p$$

A moduláris inverzhez a `pow(nevező, -1, p)` függvényt használjuk. Az eredmény koordinátái:

$$x_3 = (\lambda^2 - x_1 - x_2) \pmod p$$
$$y_3 = (\lambda(x_1 - x_3) - y_1) \pmod p$$

### 2.3. Skalárszorzás – Double-and-Add (`Point.__rmul__`)

A $k \cdot P$ műveletet a **Double-and-Add** algoritmus számítja ki $O(\log k)$ lépésben $k$ bináris bitjei alapján ($0P = \infty$, $1P = P$, $k\infty = \infty$). Míg $Q = k \cdot P$ gyors, $P$ és $Q$ ismeretében $k$ visszafejtése az **ECDLP** (Elliptikus Görbe Diszkrét Logaritmus Probléma), amely 256 bites görbén számításilag megoldhatatlan.

---

## 3. ECDSA Digitális Aláírás (`ecdsa.py`)

A szabványos `secp256k1` görbén ($y^2 \equiv x^3 + 7 \pmod P$, $G$ generátorpont, $N$ rend):

- **`generate_keypair()`**: véletlen privát kulcs $d \in [1, N - 1]$ (`secrets.randbelow(N - 1) + 1`), publikus kulcs $Q = d \cdot G$.
- **`sign(private_key, message)`**:
  1. $z = \text{SHA-256}(\text{message})$ egész számként.
  2. Véletlen egyszer használatos $k \in [1, N - 1]$, $R = k \cdot G$, $r = R_x \bmod N$.
  3. $s = k^{-1} \cdot (z + r \cdot d) \pmod N$.
  4. Eredmény: $(r, s)$.
- **`verify(public_key, message, signature)`**:
  1. Ellenőrzi $1 \le r < N$ és $1 \le s < N$.
  2. $w = s^{-1} \pmod N$, $u_1 = (z \cdot w) \bmod N$, $u_2 = (r \cdot w) \bmod N$.
  3. $X = u_1 \cdot G + u_2 \cdot Q$. Érvényes, ha $X \neq \infty$ és $X_x \bmod N = r$.

**Levezetés:** $X = (zw)G + (rw)(dG) = w(z + rd)G = kG = R \implies X_x \bmod N = r$.

---

## 4. Hogyan és miért működik a Blokklánc? (`blockchain.py`)

### 4.1. Tranzakciók és Coinbase jutalom (`Transaction`)

A `Transaction` kétféle tranzakciót kezel:
- **Normál tranzakció (`sender: Point`):** `sender != recipient`, `amount > 0`, rendelkezik `timestamp` mezővel (amely bekerül az aláírandó `_payload()`-ba, így két azonos összegű utalás is eltérő aláírást kap), és érvényes ECDSA aláírással kell rendelkeznie.
- **Coinbase jutalomtranzakció (`sender = None`):** új érméket bocsát ki a bányász számára (`mining_reward = 50.0`). Nincs aláírása, és minden bányászott blokkban **pontosan egy** szerepelhet belőle, kizárólag a **0. indexen**, pontosan `mining_reward` összeggel.

### 4.2. Egyenleg-követés és kettős költés elleni védelem (`get_balance`, `add_block`)

A `Blockchain.get_balance(address, up_to_block=None)` metódus végigjárja a láncot (vagy az első `up_to_block` blokkot: `self.chain[:up_to_block]`), levonja a küldött és hozzáadja a fogadott összegeket.

Az `add_block(transactions, miner_address)` bányászat előtt ellenőrzi:
1. Nem szerepel kézi Coinbase (`sender is None`) a bemeneti listában, és minden tranzakció aláírása érvényes.
2. Minden küldőnek elegendő a fedezete, **figyelembe véve a blokkon belüli többes költést is**.
3. A validált lista elé fűzi a Coinbase jutalmat (`[coinbase] + transactions`), majd kibányássza a blokkot.

### 4.3. A Merkle-fa (`Block.calculate_merkle_root`)

A blokk fejléce a nyers tranzakciós lista helyett a tranzakciókból párosával SHA-256 hasheléssel épített **Merkle-fa** gyökerét (`merkle_root`) tárolja (üres listánál `"0" * 64`, páratlan számú elemnél az utolsó hash duplikálásával):

```text
                merkle_root = SHA256(H12 + H33)
                       /               \
          H12 = SHA256(H1 + H2)    H33 = SHA256(H3 + H3)
             /           \                /        \
        H1 = H(tx1)   H2 = H(tx2)    H3 = H(tx3)  (duplikálva)
```

Bármely tranzakció legkisebb módosítása megváltoztatja a `merkle_root`-ot, ami azonnal megváltoztatja a blokk hash-ét is.

### 4.4. 256 bites `target` alapú Proof-of-Work (`Block.mine_block`)

A bányászat matematikai feltétele a 256 bites egész szám összehasonlítás:

$$\text{int}(\text{hash}, 16) < \text{target}, \quad \text{ahol } \text{target} = 2^{256 - \text{difficulty\_bits}}$$

A `nonce` 0-ról indul, és egyesével nő, amíg a determinisztikus JSON-ból számolt SHA-256 hash egész számként kisebb nem lesz a `target`-nél. A `target` része a `calculate_hash()` bemenetének, és az `is_chain_valid()` minden blokkra ellenőrzi a célérték helyességét (`current.target == self.target`).

### 4.5. Teljes lánc validálása (`is_chain_valid`)

1. **Genezis blokk (`chain[0]`):** ellenőrzi, hogy `index == 0`, `previous_hash == "0" * 64`, `target == self.target`, a `merkle_root` és a `hash` pontos, valamint teljesül a PoW feltétel (`int(hash, 16) < target`).
2. **Minden további blokk (`i >= 1`):**
   - `current.index == i` és `current.target == self.target`,
   - a 0. tranzakció szabályos Coinbase (`sender is None`, `amount == mining_reward`, `is_valid()`),
   - az összes többi tranzakció érvényes normál tranzakció, és visszamenőlegesen (`get_balance(tx.sender, up_to_block=i)`) elegendő fedezettel rendelkezik (blokkon belüli kettős költés kizárásával),
   - `current.merkle_root == current.calculate_merkle_root()`,
   - `current.hash == current.calculate_hash()` és `int(current.hash, 16) < current.target`,
   - `current.previous_hash == previous.hash`.

### 4.6. Konszenzus és láncválasztás (`resolve_conflicts`)

Versengő láncok (elágazás / fork) esetén a **legnagyobb kumulatív munka** elve dönt:

$$W = \sum_{\text{block} \in \text{chain}} \left\lfloor \frac{2^{256}}{\text{block.target}} \right\rfloor$$

A `resolve_conflicts(other_chains)` figyelmen kívül hagy minden érvénytelen láncot, és ha talál a sajátjánál nagyobb kumulatív munkájú (vagy azonos munka mellett hosszabb) érvényes láncot, átveszi azt.

---

## 5. Tesztek és futtatás (`main.py`)

A `main.py` 6 részben teszteli a teljes rendszert:
1. **Kis elliptikus görbe:** szinguláris és $p \le 3$ görbék elutasítása, görbén kívüli pont, `2P`, `3P`, `P + (-P) = ∞`, `19P = ∞`.
2. **ECDSA (`secp256k1`):** eredeti üzenet, módosított üzenet, idegen kulcs.
3. **Érvénytelen tranzakciók és fedezet:** aláíratlan, idegen kulccsal aláírt, önmagának küldött, fedezet nélküli (`60.0 > 50.0`), blokkon belüli kettős költés (`30.0 + 30.0 > 50.0`) és kézi Coinbase elutasítása.
4. **Többblokkos lánc:** induló Coinbase blokk + 3 további blokk valós utalásokkal, egyenlegek ellenőrzése, `is_chain_valid() == True`.
5. **6 blokklánc elleni támadás** (`is_chain_valid() == False`): összeg módosítása, összeg módosítása + újrabányászás, Merkle-root manipulálása + újrabányászás, könnyített `target` + újrabányászás, Coinbase jutalom hamisítása + újrabányászás, genezis blokk manipulálása.
6. **Versengő láncok feloldása (`resolve_conflicts`):** gyengébb lánc átveszi az erősebb érvényes láncot, miközben a hosszabb, de manipulált láncot elutasítja.

Futtatás a projekt `.venv` környezetében:

```powershell
.\.venv\Scripts\python.exe main.py
```
