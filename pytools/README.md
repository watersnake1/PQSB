# pytools: password locks, PQSB attestations and PQSB multisig

Three command-line tools for the transaction types in the design notes
"Password locks, PQSB OP_RETURN attestations and PQSB multisig". Each one builds, signs and checks a spend and writes
it to a file. None of them broadcasts: send the spend from your own node.

All of this is experimental. Try it on regtest or signet before you use real funds.

| Tool | What it builds | Quantum-safe? |
| --- | --- | --- |
| `pwlock.py` | A P2WSH output locked to a password, with or without a signature | No: as safe as its ECDSA key |
| `pqsb_attest.py` | A SegWit PQSB spend that carries one OP_RETURN payload, signed by the vault | Yes, up to the vault's level |
| `pqsb_multisig.py` | One PQSB lock whose last check is k-of-n over ordinary co-signer keys | Only the holder's part |

The tools use Python 3 and the repository's `qsb2` engine (`pqai-btc-everything/implementation-app/qsb2`). They take
everything from the engine rather than carry their own copy:

- secp256k1 and ECDSA;
- BIP 143 and addresses;
- the script model;
- Bitcoin Core's consensus library, through `verifier/`;
- the lock with tags and the solver;
- the CLI's mode-600 file writes and sign-once guard.

If your checkout is laid out differently, set `QSB2_PATH` to the folder that holds `qsb2/`.

To search at a real level, build the solver (`solver/build.sh`). The consensus check needs `verifier/` built
(`cargo build --release`). On mainnet, the tools refuse to write a spend unless that check runs and passes.

## pwlock.py

```
pwlock.py new LOCK.json --network regtest [--type sig|bare] [--random] [--password-file F]
pwlock.py show LOCK.json
pwlock.py spend LOCK.json --funding FUND.hex --to ADDR[:SATS] ... --fee-rate 2 [--op-return-text T] [--out SPEND.hex]
```

The lock comes in two types:

- **Signed lock (default):** `OP_SHA256 <SHA256(pw)> OP_EQUALVERIFY <pubkey> OP_CHECKSIG`. A spend needs the
  password and the key in the lock file.
- **Bare lock:** `OP_SHA256 <SHA256(pw)> OP_EQUAL`. Anyone who sees the password in the mempool can copy it into a
  transaction of their own, so it is for public bounties only. The regtest test shows this: the same witness, moved
  onto a thief's outputs, is accepted.

The address commits to the hash, so anyone can test guesses against it offline. Use `--random`, which makes a 32-byte
secret, unless the password is long and random. Passwords are limited to 80 bytes, the relay limit for a witness item.

## pqsb_attest.py

```
pqsb_attest.py new V1.json --network regtest [--level 80] [--test-limits]
pqsb_attest.py encode --text "..." | --doc FILE | --data-hex H | --next-vault ADDR|LOCK.json | --next-index N [--chain]
pqsb_attest.py attest V1.json --funding FUND.hex [--to ADDR:SATS ...] [--change-vault V2.json]
                      --text "..." [--next-vault] [--chain] --fee-rate 2 [--solver PATH | --python]
pqsb_attest.py verify SPEND.hex --funding FUND.hex [--expect-vault ADDR]
```

Outputs are written in this order: payments, then the change vault, then one OP_RETURN. Every output is inside every
digest the search hashes, so the vault signs the payload.

The change vault is made and written to disk before the search, because its address is one of the signed outputs. If
a run fails, the next run reuses it. When the spend is written, the change vault's file records the outpoint that
funds it. To attest again from the change vault, pass `--funding V1.spend.hex`.

`attest` refuses change too small to pay for the change vault's own later spend at 1 sat/vB (`--small-change`
overrides this). It writes `V1.spend.hex` and a public `V1.attest.json` record for readers. A vault signs once: a
second attest is refused.

The payload envelope is at most 80 bytes, so every relaying node accepts it:

| Offset | Size | Field |
| --- | --- | --- |
| 0 | 4 | Magic `PQAT` |
| 4 | 1 | Version `0x01` |
| 5 | 1 | Kind: 1 text, 2 document SHA-256, 3 next vault by output index, 4 next vault by script hash, 5 raw bytes |
| 6 | 1 | Flags: bit 0 = the change vault continues the identity |
| 7 | up to 73 | Body |

`--next-vault` with no value names the change vault by its output index (kind 3). Given an address or a lock file, it
names that vault by script hash (kind 4). `--allow-large` lifts the 80-byte limit, for nodes that relay more.

`verify` takes the spend alone and needs no secrets. It checks:

- that the witness script has the shape of a PQSB lock;
- the spend, with the script model and the consensus library;
- the relay limits.

It then names the vault that signed and decodes the payload, including the next vault.

## pqsb_multisig.py

```
pqsb_multisig.py keygen KEY.json --network regtest                       # each co-signer
pqsb_multisig.py new MS.json --network regtest --cosigner alice.json --cosigner BOB_PUBKEY --threshold 2 [--holder-key]
pqsb_multisig.py prepare MS.json --funding FUND.hex --to ADDR[:SATS] ... --fee-rate 2 [--text "..."]
pqsb_multisig.py cosign MS.request.json --key alice.json [--policy POLICY.json] [--cosign-info MS.cosign.json]
pqsb_multisig.py finalize MS.json MS.request.json alice.sig.json ...
pqsb_multisig.py verify MS.spend.hex --funding FUND.hex
```

The lock is `qsb2`'s lock with tags, with its tail `<pubkey> OP_CHECKSIG` replaced by
`OP_k <K1> .. <Kn> OP_n OP_CHECKMULTISIG`.

The lock already uses all 201 operations, and OP_CHECKMULTISIG counts n more. So the tool drops 2 commitments per key,
which removes one `OP_2DROP` each. For example, 2-of-3 at level 80 has 107 commitments, not 113. The script is
2,624 bytes, still at 201 operations, and its witness has 46 items. `HybridLock` is a subclass of `TagLock`, so the
solver and the rest of the engine are unchanged.

### Security figures

- **Forgery bound:** the formula for one forgery try doesn't depend on the number of commitments, so it is the level's
  own.
- **Signing work:** the signer needs a little more work with fewer commitments. `new` samples the new layout once
  (`--draws`, default 400, about 35 s) and stores the result in the lock file.
- **Proof coverage:** the machine-checked model in `pqsb-lean/` covers the 113-commitment layout only.

### Signing flow

1. **`prepare`:** the holder searches the nonce. The openings stay in the lock file (mode 600). The tool writes
   `MS.request.json`, which holds the unsigned transaction, amount, witness script and script code, and no openings.
2. **`cosign`:** each co-signer works from the transaction itself, not from claims in the request:
   - checks the outputs against an optional policy (`allowed_addresses`, `max_output_sats`, `max_total_sats`,
     `max_fee`, `max_fee_rate`, `allow_op_return`);
   - computes the BIP 143 digest over the script code after the last `OP_CODESEPARATOR`;
   - signs it.
3. **`finalize`:** the holder checks each signature against its key and this transaction, and with `--holder-key`
   adds the holder's own signature. It assembles `OP_0 <sigs in key order> <PQSB items> <script>`, runs every check,
   and writes the spend once.

A co-signer's refusal is safe, because no opening has left the holder's machine. `prepare --discard-pending` searches
a new transaction. Signatures made for the old one are then refused.

Standard PSBT signers and hardware wallets won't produce these signatures, because of the script code after
`OP_CODESEPARATOR`. Co-signers use `cosign`.

## Engine change

`qsb2/model.py` now models `OP_EQUAL` (for the bare lock) and `OP_CHECKMULTISIG` (for the hybrid lock). It previously
modelled only `OP_CHECKMULTISIGVERIFY`. Nothing else in `qsb2` changed.

`pqsb_attest.py` and `pqsb_multisig.py` use the list form of `p2wsh_build_spend` and `pay_outputs` from the
multi-output work (PR #55).

## Tests

```
python3 pytools/tests/test_pytools.py                                  # 16 tests, synthetic funding, no node
BITCOIN_BIN=/path/to/bin python3 pytools/tests/regtest_e2e.py [--real] # a regtest node: mempool and mining
```

The regtest run exercises every tool through its command line:

- It funds each lock from the node's wallet and runs `testmempoolaccept` under default relay rules on each spend. It
  then mines the spend.
- It covers the thief test of both password locks, an attestation with a payment and a change vault, a second
  attestation from that change vault, and a 2-of-3 hybrid spend signed by one co-signer and the holder.
- `--real` runs the attestation and multisig at level 64 with the native solver, in place of test limits.
