import time

from blockchain import Blockchain, Transaction
from curve import EllipticCurve, Point
from ecdsa import generate_keypair, sign, verify


def test_small_curve() -> None:
    print("1. Kis elliptikus görbe teszt: y^2 ≡ x^3 + 2x + 2 (mod 17)")
    for a, b, p in [(0, 0, 17), (2, 2, 3)]:
        try:
            EllipticCurve(a, b, p)
            raise AssertionError("Érvénytelen/szinguláris görbének hibát kellett volna dobnia.")
        except ValueError:
            pass
    print("   [OK] Szinguláris és p <= 3 görbék elutasítva.")

    small_curve = EllipticCurve(2, 2, 17)
    p = Point(small_curve, 5, 1)
    p_inv = Point(small_curve, 5, 16)
    infinity = Point(small_curve, None, None)

    try:
        Point(small_curve, 5, 2)
        raise AssertionError("Görbén kívüli pontnak hibát kellett volna dobnia.")
    except ValueError:
        pass

    assert p + p == Point(small_curve, 6, 3)
    assert p + p + p == Point(small_curve, 10, 6)
    assert 3 * p == Point(small_curve, 10, 6)
    assert p + p_inv == infinity
    assert 19 * p == infinity
    print(f"   [OK] P = {p}, 2P = {p + p}, 3P = {3 * p}, 19P = {19 * p}")


def test_ecdsa() -> None:
    print("\n2. ECDSA digitális aláírás teszt (secp256k1)")
    alice_priv, alice_pub = generate_keypair()
    _, bob_pub = generate_keypair()

    msg = "Teszt üzenet aláírásra"
    sig = sign(alice_priv, msg)

    assert verify(alice_pub, msg, sig) is True
    assert verify(alice_pub, msg + "!", sig) is False
    assert verify(bob_pub, msg, sig) is False
    print("   [OK] Eredeti üzenet elfogadva, módosított üzenet és idegen kulcs elutasítva.")


def test_invalid_transactions() -> None:
    print("\n3. Érvénytelen tranzakciók, fedezet és kettős költés tesztelése")
    blockchain = Blockchain(difficulty_bits=14, mining_reward=50.0)
    alice_priv, alice_pub = generate_keypair()
    bob_priv, bob_pub = generate_keypair()
    _, miner_pub = generate_keypair()

    blockchain.add_block([], alice_pub)
    assert blockchain.get_balance(alice_pub) == 50.0

    unsigned_tx = Transaction(alice_pub, bob_pub, 10.0)
    try:
        blockchain.add_block([unsigned_tx], miner_pub)
        raise AssertionError("Aláíratlan tranzakciót el kellett volna utasítani.")
    except ValueError:
        print("   [OK] Aláíratlan tranzakció elutasítva.")

    forged_tx = Transaction(alice_pub, bob_pub, 10.0)
    forged_tx.sign(bob_priv)
    try:
        blockchain.add_block([forged_tx], miner_pub)
        raise AssertionError("Idegen kulccsal aláírt tranzakciót el kellett volna utasítani.")
    except ValueError:
        print("   [OK] Idegen privát kulccsal aláírt tranzakció elutasítva.")

    self_tx = Transaction(alice_pub, alice_pub, 10.0)
    self_tx.sign(alice_priv)
    try:
        blockchain.add_block([self_tx], miner_pub)
        raise AssertionError("Önmagának történő utalást el kellett volna utasítani.")
    except ValueError:
        print("   [OK] Önmagának történő utalás elutasítva.")

    overdraft_tx = Transaction(alice_pub, bob_pub, 60.0)
    overdraft_tx.sign(alice_priv)
    try:
        blockchain.add_block([overdraft_tx], miner_pub)
        raise AssertionError("Fedezet nélküli tranzakciót el kellett volna utasítani.")
    except ValueError:
        print("   [OK] Fedezet nélküli tranzakció (60.0 > 50.0) elutasítva.")

    double_spend_1 = Transaction(alice_pub, bob_pub, 30.0, timestamp=1000.0)
    double_spend_2 = Transaction(alice_pub, bob_pub, 30.0, timestamp=1001.0)
    double_spend_1.sign(alice_priv)
    double_spend_2.sign(alice_priv)
    assert double_spend_1.signature != double_spend_2.signature
    try:
        blockchain.add_block([double_spend_1, double_spend_2], miner_pub)
        raise AssertionError("Blokkon belüli kettős költést el kellett volna utasítani.")
    except ValueError:
        print("   [OK] Blokkon belüli kettős költés (30.0 + 30.0 > 50.0) elutasítva.")

    fake_coinbase = Transaction(None, alice_pub, 50.0)
    try:
        blockchain.add_block([fake_coinbase], miner_pub)
        raise AssertionError("Kézi Coinbase tranzakciót el kellett volna utasítani.")
    except ValueError:
        print("   [OK] Kézi Coinbase tranzakció elutasítva.")


def test_blockchain_and_attacks() -> None:
    print("\n4. Többblokkos lánc, Coinbase és Merkle-fa tesztelése")
    blockchain = Blockchain(difficulty_bits=15, mining_reward=50.0)
    alice_priv, alice_pub = generate_keypair()
    bob_priv, bob_pub = generate_keypair()
    charlie_priv, charlie_pub = generate_keypair()

    start = time.perf_counter()
    b1 = blockchain.add_block([], alice_pub)
    print(f"   [OK] Blokk {b1.index} (induló Coinbase Alice-nek): idő={time.perf_counter() - start:.3f}s, nonce={b1.nonce}")

    tx1 = Transaction(alice_pub, bob_pub, 25.0)
    tx1.sign(alice_priv)
    tx2 = Transaction(alice_pub, charlie_pub, 10.0)
    tx2.sign(alice_priv)
    start = time.perf_counter()
    b2 = blockchain.add_block([tx1, tx2], bob_pub)
    print(f"   [OK] Blokk {b2.index}: idő={time.perf_counter() - start:.3f}s, nonce={b2.nonce}, merkle={b2.merkle_root[:16]}...")

    tx3 = Transaction(bob_pub, charlie_pub, 20.0)
    tx3.sign(bob_priv)
    start = time.perf_counter()
    b3 = blockchain.add_block([tx3], charlie_pub)
    print(f"   [OK] Blokk {b3.index}: idő={time.perf_counter() - start:.3f}s, nonce={b3.nonce}, merkle={b3.merkle_root[:16]}...")

    tx4 = Transaction(charlie_pub, alice_pub, 15.0)
    tx4.sign(charlie_priv)
    start = time.perf_counter()
    b4 = blockchain.add_block([tx4], alice_pub)
    print(f"   [OK] Blokk {b4.index}: idő={time.perf_counter() - start:.3f}s, nonce={b4.nonce}, merkle={b4.merkle_root[:16]}...")

    assert blockchain.get_balance(alice_pub) == 80.0
    assert blockchain.get_balance(bob_pub) == 55.0
    assert blockchain.get_balance(charlie_pub) == 65.0
    assert blockchain.is_chain_valid() is True
    print("   [OK] Egyenlegek: Alice=80.0, Bob=55.0, Charlie=65.0 | is_chain_valid() = True")

    print("\n5. Blokklánc elleni támadások tesztelése")
    orig_amount = b2.transactions[1].amount
    orig_coinbase_amount = b1.transactions[0].amount
    orig_states = [
        (b.index, b.nonce, b.hash, b.previous_hash, b.merkle_root, b.target)
        for b in blockchain.chain
    ]

    def restore() -> None:
        b2.transactions[1].amount = orig_amount
        b1.transactions[0].amount = orig_coinbase_amount
        for block, (index, nonce, block_hash, prev_hash, merkle_root, target) in zip(
            blockchain.chain, orig_states
        ):
            block.index = index
            block.nonce = nonce
            block.hash = block_hash
            block.previous_hash = prev_hash
            block.merkle_root = merkle_root
            block.target = target
        assert blockchain.is_chain_valid() is True

    b2.transactions[1].amount = 999.0
    assert blockchain.is_chain_valid() is False
    print("   [OK] Támadás 1 (összeg módosítása): is_chain_valid() = False")

    for idx in range(1, len(blockchain.chain)):
        blk = blockchain.chain[idx]
        blk.previous_hash = blockchain.chain[idx - 1].hash
        blk.merkle_root = blk.calculate_merkle_root()
        blk.nonce = 0
        blk.mine_block()
    assert blockchain.is_chain_valid() is False
    print("   [OK] Támadás 2 (összeg módosítása + újrabányászás): is_chain_valid() = False")
    restore()

    b2.merkle_root = "a" * 64
    b2.nonce = 0
    b2.mine_block()
    for idx in range(3, len(blockchain.chain)):
        blk = blockchain.chain[idx]
        blk.previous_hash = blockchain.chain[idx - 1].hash
        blk.nonce = 0
        blk.mine_block()
    assert blockchain.is_chain_valid() is False
    print("   [OK] Támadás 3 (Merkle-root manipulálása + újrabányászás): is_chain_valid() = False")
    restore()

    b2.target = 2**256 - 1
    b2.nonce = 0
    b2.mine_block()
    for idx in range(3, len(blockchain.chain)):
        blk = blockchain.chain[idx]
        blk.previous_hash = blockchain.chain[idx - 1].hash
        blk.nonce = 0
        blk.mine_block()
    assert blockchain.is_chain_valid() is False
    print("   [OK] Támadás 4 (könnyített target + újrabányászás): is_chain_valid() = False")
    restore()

    b1.transactions[0].amount = 500.0
    for idx in range(1, len(blockchain.chain)):
        blk = blockchain.chain[idx]
        blk.previous_hash = blockchain.chain[idx - 1].hash
        blk.merkle_root = blk.calculate_merkle_root()
        blk.nonce = 0
        blk.mine_block()
    assert blockchain.is_chain_valid() is False
    print("   [OK] Támadás 5 (Coinbase jutalom hamisítása + újrabányászás): is_chain_valid() = False")
    restore()

    blockchain.chain[0].previous_hash = "f" * 64
    assert blockchain.is_chain_valid() is False
    print("   [OK] Támadás 6 (genezis blokk manipulálása): is_chain_valid() = False")
    restore()


def test_resolve_conflicts() -> None:
    print("\n6. Versengő láncok feloldása (resolve_conflicts / Nakamoto-konszenzus)")
    _, miner_a = generate_keypair()
    _, miner_b = generate_keypair()

    node_a = Blockchain(difficulty_bits=13)
    node_b = Blockchain(difficulty_bits=13)
    evil_node = Blockchain(difficulty_bits=13)

    node_a.add_block([], miner_a)

    node_b.add_block([], miner_b)
    node_b.add_block([], miner_b)
    node_b.add_block([], miner_b)

    for _ in range(4):
        evil_node.add_block([], miner_a)
    evil_node.chain[1].transactions[0].amount = 9999.0

    replaced = node_a.resolve_conflicts([evil_node, node_b])
    assert replaced is True
    assert len(node_a.chain) == len(node_b.chain) == 4
    assert node_a.chain[-1].hash == node_b.chain[-1].hash
    assert node_a.is_chain_valid() is True
    print(f"   [OK] A gyengébb lánc átvette az erősebb érvényes láncot (hossz={len(node_a.chain)}, munka={node_a.cumulative_work()}).")
    print("   [OK] A hosszabb, de érvénytelen (manipulált) lánc elutasítva.")


def main() -> None:
    test_small_curve()
    test_ecdsa()
    test_invalid_transactions()
    test_blockchain_and_attacks()
    test_resolve_conflicts()
    print("\nMinden teszt sikeresen lefutott!")


if __name__ == "__main__":
    main()
