# Practical Quantum Safe Bitcoin

Practical, quantum safe Bitcoin transactions with SegWit support and mempool propagation.

## Introduction

QSB builds on Binohash to give one-time signatures for Bitcoin using existing Script instructions, without relying on
the hardness of elliptic-curve discrete logarithms. PQB reduces QSB's signing cost and script size.

Our construction is general: it captures QSB, Binohash and PQB as special cases. This shows their common structure
and gives a framework for the formal analysis of signing cost and security. This repository builds two new
instances: Legacy PQSB, which depends on legacy Bitcoin Script, and SegWit PQSB, which supports SegWit v0. They give
three improvements:

* **Faster signing.** At a 124-bit classical forgery target, Legacy PQSB requires about 2^28.7 expected signing
  trials. Thirty spends at that level took 0.8 s on average in the solver on one RTX 5090. On a MacBook M3 the
  estimate is about 26 s on its GPU, where five spends took 10 to 23 s, and 4 minutes in Python on its 8 cores.
  A spend at that level was mined on mainnet in block 978,560.
* **A tradeoff between signing time and forgery resistance.** Raising Legacy PQSB's forgery target to about 132
  bits requires about 2^35.2 signing trials: about 11 s expected on one RTX 5090, where three spends took 8 to 20 s.
  Legacy PQSB comes at seven levels, from 92 to 140 bits, and SegWit PQSB at ten, from 64 to 95.
* **SegWit compatibility with mempool propagation.** SegWit PQSB fits the standard P2WSH relay limits, so any
  node relays its spends; QSB and PQB require nonstandard legacy Script. At an 80-bit classical forgery target it
  requires about 2^27.5 signing trials: by the rates measured on this lock, under a second on one RTX 5090, about
  3 s on a MacBook M3's GPU and about 2 s on its CPU build. That is the lock with tags over groups, which has been
  spent on regtest at level 80 and not on mainnet. A spend of the lock with pins before it was mined on mainnet at
  level 88, as were three spends of the lock without pins before that.

The level tables below give each setting's figures, and [`docs/`](docs/) what was measured and what is estimated.
Computation costs are separate from Bitcoin transaction fees.

## Experimental software

**This is experimental software. Do not trust it with coins you cannot afford to lose.**

* Nothing here has been audited.
* The forgery figures rest on our security arguments and on the assumptions in [`docs/security.md`](docs/security.md).
  For SegWit PQSB's lock at levels 64, 72, 80 and 88 the bound and the pool rule are machine-checked on a model with
  entries as indices, not on the script ([`docs/tags.md`](docs/tags.md), "What is proved"). The part of the signer's
  solutions that is kept is simulated, and the script and the software that makes and spends a lock are tested, not
  proved. No proof has been machine-checked for Legacy
  PQSB's script.
* Legacy PQSB's list selections have no clamp; that every accepted spend selects the disclosed entries is an
  argument, tried by the tests, not a proof.
* A mistake in a script, in key generation, or in the handling of `lock.json` can lose the coins for good.
* Secrets are stored in plaintext in this demo, so it should not be used to secure large sums.

Run every step on regtest first, then lock a small amount.

## The locks and their levels

A level is the classical forgery work, in bits: a forger who holds the openings of one spend succeeds with chance at
most 2^-level a try. The signer's tries are the expected tries to find a spend.

**SegWit PQSB: the P2WSH lock with tags over groups** ([`docs/tags.md`](docs/tags.md)). The spend is standard: any
node relays it.

A tag covers a group of two or three positions, and a spend is published only if it leaves a forger at most the cap
of arrangements. The table is a subset of the possible settings: for each level, the layout with the fewest signer's
tries within half a bit of the bound, from a search over 2 to 4 groups, 7 to 10 positions and caps 1 to 6.

| level | positions | commitments | cap | lengths of T | bytes | signer's tries | RTX 5090 | MacBook M3, GPU | MacBook M3, CPU build |
|---|---|---|---|---|---|---|---|---|---|
| 64 | 8 | 113 | 1 | 58, 7 × 59 | 2,686 | 2^11.46 | under a second | under a second | under a second |
| 72 | 8 | 113 | 1 | 57, 7 × 59 | 2,686 | 2^19.46 | under a second | under a second | under a second |
| 77 | 9 | 82 | 4 | 57, 8 × 59 | 2,036 | 2^24.90 | under a second | under a second | under a second |
| 79 | 8 | 113 | 2 | 56, 7 × 59 | 2,686 | 2^26.99 | under a second | 2 s | 2 s |
| 80 | 8 | 113 | 1 | 56, 7 × 59 | 2,686 | 2^27.46 | under a second | 3 s | 2 s |
| 85 | 9 | 82 | 4 | 56, 8 × 59 | 2,036 | 2^32.90 | 1 s | 2 min | 95 s |
| 87 | 8 | 113 | 2 | 55, 7 × 59 | 2,686 | 2^34.99 | 6 s | 10 min | 7 min |
| 88 | 8 | 113 | 1 | 55, 7 × 59 | 2,686 | 2^35.46 | 9 s | 14 min | 9 min |
| 93 | 9 | 82 | 4 | 55, 8 × 59 | 2,036 | 2^40.90 | 6 min | 10 hours | 6.7 hours |
| 95 | 8 | 113 | 2 | 54, 7 × 59 | 2,686 | 2^42.99 | 27 min | 43 hours | 29 hours |

Every script has 201 operations and three groups, and the bound of level L is 2^-L.00. The times are the tries over
rates measured on this lock at level 80: 5.40 billion tries a second on the RTX 5090, the average of five runs of
about 20 s ([`../benchmarks/rtx5090-segwit-tags.md`](../benchmarks/rtx5090-segwit-tags.md)), and on the M3 57.1
million on its GPU and 85.0 million on its 8 CPU cores with the SHA-256 instructions
([`../benchmarks/macbook-m3-hybrid.md`](../benchmarks/macbook-m3-hybrid.md)). With both of the M3's builds at once
(`--hybrid`) the rate was 141.4 million, 0.6 of the CPU build's time. They are estimates: no spend above level 80 has
run at its real lengths. [`docs/tags.md`](docs/tags.md) has what is proved, simulated, measured and not yet run.

**Locks made before.** SegWit PQSB's earlier lock, with pins ([`docs/pins.md`](docs/pins.md)), is no longer made. It
needs 6.9 to 20 times more tries at the level of the same name. A lock with pins that is already funded is not
affected and is spent as before: `p2wsh spend` and the PQSB builder load its `LOCK.json` as the lock it is. The same
holds for the first SegWit PQSB, the P2WSH lock without pins ([`docs/p2wsh.md`](docs/p2wsh.md)).

**Legacy PQSB: the legacy lock with four components** ([`docs/legacy.md`](docs/legacy.md)). A nonce component and three
subset components over one list of secrets, each with its own vector of committed scalars. Both transactions are
nonstandard and go to a miner directly.

| level | D | list, openings | scalars | signer's tries | RTX 5090 | MacBook M3, GPU |
|---|---|---|---|---|---|---|
| 92 | 57, 57, 57, 57 | 206; 4, 4, 4 | 30, 37, 40, 43 | 2^19.80 | under a second | under a second |
| 100 | 56, 57, 57, 57 | 206; 4, 4, 4 | 30, 37, 40, 43 | 2^26.11 | under a second | 2 s |
| 108 | 56, 56, 57, 57 | 206; 4, 4, 4 | 30, 37, 40, 43 | 2^27.25 | under a second | 8 s |
| 116 | 56, 56, 56, 57 | 206; 4, 4, 4 | 30, 37, 40, 43 | 2^28.05 | under a second | 15 s |
| 124 | 56, 56, 56, 56 | 206; 4, 4, 4 | 30, 37, 40, 43 | 2^28.71 | under a second | 26 s |
| 132 | 55, 56, 56, 56 | 222; 4, 4, 4 | 48, 26, 26, 27 | 2^35.15 | 11 s | 19 min |
| 140 | 56, 56, 55, 55 | 230; 3, 4, 5 | 28, 29, 30, 28 | 2^41.27 | 17 min | 25 hours |

Every script has 198 or 199 operations and 9,987 to 10,000 bytes. The exact figures are in
[`docs/legacy.md`](docs/legacy.md).

The times are based on our benchmarks.

## Build

Python 3.12 or later, with no packages. For the rest:

```sh
solver/build.sh                           # the solver: the CPU build; with the SHA instructions (ARM, x86-64 with SHA-NI); on Apple silicon Metal; the GPU build where nvcc is found
(cd verifier && cargo build --release)    # Bitcoin Core's consensus library, for the checks; needs Rust and a C++ compiler
python3 tests/run.py                      # the quick tests, about a minute
python3 -m qsb2 count                     # every lock: bytes, operations, figures, times
python3 -m qsb2 legacy rate               # the legacy search's rates on this machine, and the time to sign each level
python3 -m qsb2 p2wsh rate                # the SegWit search's rate on this machine, and the time to sign each level
```

The spend commands run Bitcoin Core's consensus library on every spend before they write it, when `verifier/` is
built. Build it.

## How to spend

**From a local page.** `python3 tools/pqsb_app.py` walks through a spend in either mode, at the level you choose, with
the expected time to sign on the hardware you choose ([`docs/pqsb-app.md`](docs/pqsb-app.md)); `python3 tools/pqsb_cli.py`
asks the same steps in the terminal. The commands below do the same by hand.

**On regtest first.** With Bitcoin Core's `bitcoind` in `BITCOIN_BIN`, a demo builds a lock, funds it, finds the
spend, checks it and mines it on a private regtest node:

```sh
export BITCOIN_BIN=/path/to/bitcoin/bin
python3 -m qsb2 p2wsh demo --level 64 --real        # SegWit PQSB at its real lengths: a second on a CPU
python3 -m qsb2 legacy demo --level 124 --D 58     # Legacy PQSB at a low-work length: seconds
python3 -m qsb2 legacy demo --level 124 --D 56     # Legacy PQSB at its real lengths: seconds with the GPU build
python3 tests/run.py --regtest                      # every demo the tests run
```

**SegWit PQSB.**

```sh
python3 -m qsb2 p2wsh new lock.json --level 80      # prints the address to fund
# fund that address once, from any wallet; save the funding transaction's hex as fund.hex
python3 -m qsb2 p2wsh spend lock.json --outpoint TXID:VOUT --amount SATS --to ADDRESS --fee SATS --funding fund.hex
bitcoin-cli sendrawtransaction $(cat lock.spend.hex)
```

`spend` searches with the GPU build when there is one, then a CPU build with the SHA-256 instructions (ARM, or x86-64
with the SHA extensions), then the CPU build. The spend is about
1,180 vB (1,065 vB at levels 77, 85 and 93) and standard, so any node relays it. `spend` also takes a `lock.json` of
an earlier SegWit lock, with pins or with none, and spends it as before.

**Several addresses, and change.** A spend takes the lock's whole coin, and can pay several addresses: give `--to`
once for each, as `ADDRESS:SATS` for an amount, and one of them, at most, as a bare `ADDRESS`, which takes all that is
left after the others and the fee. With no bare address, the amounts and the fee must add up to the coin exactly.

```sh
python3 -m qsb2 p2wsh new change.json --level 80    # a new lock, for the change: its address is one of the outputs
python3 -m qsb2 p2wsh spend lock.json --outpoint TXID:VOUT --amount SATS --funding fund.hex --fee SATS \
    --to PAYEE:50000 --to CHANGE_ADDRESS
```

The outputs enter the signature only through the digest of them all, so their number changes nothing in the search:
each output past the first adds 31 vB (P2WPKH) or 43 vB (P2WSH or Taproot) to the spend. Change goes to a new lock,
never back to the address of the coin being spent, which `spend` refuses: a second spend of a lock would show more of
its openings. The change's lock is spent in its turn with a spend of its own, about 1,180 vB.

**Legacy PQSB.**

```sh
python3 -m qsb2 legacy new lock.json --level 124    # or another level of the table
python3 -m qsb2 legacy fundtx lock.json --input TXID:VOUT --input-sats S --value V --change ADDRESS --fee F > fund.unsigned.hex
bitcoin-cli signrawtransactionwithwallet $(cat fund.unsigned.hex)    # save the signed hex as fund.hex
python3 -m qsb2 legacy spend lock.json --funding fund.hex --to ADDRESS --fee F
```

A Legacy spend pays one address. In a legacy digest the outputs themselves come after the nonce the solver searches,
and the solver's builds have room there for one output, its script at most 34 bytes, at every level: `spend` refuses
more outputs before the search, but with `--python`, which is far too slow at a real level.

An ordinary wallet cannot pay a bare script, so `fundtx` builds the funding transaction. It can also sign it with the
key of an ordinary P2WPKH output (`--key`, see [`docs/legacy.md`](docs/legacy.md)). The funding output holds the whole
script, about 10,000 bytes, so the funding transaction alone costs about 40,000 sats at 4 sat/vB. Both transactions
are nonstandard: send the funding and then the spend to a miner that takes nonstandard transactions. `spend` searches
with the solver when one is built (`--solver PATH`, or `--python` for the Python search), except the plain CPU build
`search_cpu` on a CPU with the SHA-256 instructions, where Python's hashlib uses them and the Python search is faster.
Levels up to 124 take minutes in Python or with a CPU build that has the SHA instructions; 132 and 140 need the GPU
build.

**Secrets and one use.** `lock.json` holds the secrets. It is written with mode 600; never commit it or send it. A
lock is spent once. The tools refuse a second, different spend, which would show more openings.

## Explorer

`python3 -m qsb2 scan` reads the blocks of your own Bitcoin Core node over RPC on localhost (cookie authentication, no
txindex), finds every PQSB transaction in both modes from block 978,243, classifies each by its script's layout and
level, checks every spend with the model and Bitcoin Core's consensus library, and writes `explorer/index.json`.
`--follow` keeps it running, and `--mempool` adds unconfirmed SegWit spends. `explorer/index.html` is a static page
that reads only that file. [`docs/explorer.md`](docs/explorer.md) has the node's setup, the service files, and how to
publish the page; `python3 tests/scan.py` tests it (end to end on regtest with `BITCOIN_BIN`).

## What has run

* SegWit PQSB, the lock with tags: six spends at level 80 at its real lengths on regtest on a MacBook M3, each
  accepted by the mempool under the default relay rules and mined, without the consensus library
  ([`../benchmarks/macbook-m3-hybrid.md`](../benchmarks/macbook-m3-hybrid.md), section 6); not spent on mainnet. With the CPU build, ten spends of each level's layout
  from test locks, each accepted by Bitcoin Core's consensus library and within the relay limits: at their real
  lengths for levels 64 to 80, at shorter lengths for 85 to 95 ([`docs/tags.md`](docs/tags.md)).
* SegWit PQSB's earlier lock, with pins, at level 88: spent on mainnet in block 978,542 ([`docs/pins.md`](docs/pins.md));
  `python3 tests/pins.py` checks the spend from its two transactions. On regtest, at their real lengths: level 64
  with the CPU build; ten spends at level 80 and one at 88 with the GPU build on an RTX 5090; seven at level 80 on a
  MacBook M3's GPU, two of them with the faster Metal build, 75 and 78 s in the solver.
* The first version of SegWit PQSB, with 88 commitments and a clamp on the last index: spent on mainnet in blocks
  978,245 and 978,324 ([`docs/mainnet.md`](docs/mainnet.md)). `python3 -m qsb2 check-mainnet` checks both spends from
  public data. The lock without pins that followed it was spent at level 80 on mainnet in block 978,456
  ([`../implementation-main/docs/mainnet.md`](../implementation-main/docs/mainnet.md)), and on regtest at levels 64 to 80 ([`docs/p2wsh.md`](docs/p2wsh.md), [`docs/bench-macbook-metal.md`](docs/bench-macbook-metal.md)).
* Legacy PQSB at level 124 on mainnet: funded in block 978,535 and spent in block 978,560, both mined by MARA Pool
  ([`docs/mainnet.md`](docs/mainnet.md)); `python3 tests/run.py` checks the spend from its two transactions.
* Legacy PQSB at level 124, at its real lengths: found in Python on 4 cores in 97 s, accepted by Bitcoin Core's
  consensus library and mined on regtest. With the GPU build on an RTX 5090, 33 spends at level 124 (0.8 s on
  average in the solver) and three at level 132 (7.6 to 19.5 s), found, checked and mined on regtest. Level 140 has
  not been spent.

## Layout

| path | what it is |
|---|---|
| `qsb2/predicate.py` | the short-distance predicate and its ECDSA form; the correction delta; the chances of a try |
| `qsb2/p2wsh_tags.py` | SegWit PQSB, the P2WSH lock with tags over groups, and its levels: script, schedule and joins, the signer's choice of tags, the arrangements a spend leaves, witness, lock files of this lock and of the earlier ones |
| `qsb2/p2wsh_pins.py` | SegWit PQSB's earlier lock, with pins, and its levels: no longer made, still loaded and spent |
| `qsb2/p2wsh.py` | what SegWit PQSB builds on: key generation, the gates, digests, the signer's test and search; the P2WSH lock without pins |
| `qsb2/legacy_four.py` | Legacy PQSB and its levels: script, figures, search on every core, scriptSig |
| `qsb2/legacy_four_solver.py` | Legacy PQSB's jobs for the solver, modes 7 and 8, and its runs |
| `qsb2/estimates.py` | the rates measured before, and the time estimates from them |
| `qsb2/solver.py` | SegWit PQSB's jobs for the solver, and its runs |
| `qsb2/legacy.py` | what Legacy PQSB builds on: the spend transaction and its preimage, the dummy signatures, a model of the stack, the Python search workers, and the cut digests of the solver's jobs |
| `qsb2/model.py` | a model of every script with Bitcoin's consensus limits, as a second check |
| `qsb2/check.py` | Bitcoin Core's consensus library through `verifier/`, and a regtest node |
| `qsb2/ecc.py`, `script.py`, `tx.py` | secp256k1 and ECDSA, Script, transactions and their two digests, addresses |
| `qsb2/cli.py` | the commands of `python3 -m qsb2` |
| `qsb2/scan.py`, `qsb2/rpc.py` | the explorer's scanner, and its RPC client for your own node ([`docs/explorer.md`](docs/explorer.md)) |
| `explorer/index.html` | the explorer's static page; the scanner writes `index.json` beside it |
| `solver/` | the search kernels: CUDA and CPU builds of one source, and a Metal build for Apple silicon (`search.metal`) |
| `verifier/` | a Rust check through libbitcoinconsensus |
| `mainnet/` | the fundings and the spends on mainnet, of both modes, as hex |
| `docs/` | [`tags.md`](docs/tags.md), [`pins.md`](docs/pins.md), [`p2wsh.md`](docs/p2wsh.md), [`legacy.md`](docs/legacy.md), [`security.md`](docs/security.md), [`mainnet.md`](docs/mainnet.md) |
| `tests/run.py`, `tests/tags.py`, `tests/pins.py`, `tests/scan.py`, `tests/once.py` | the tests; `tests/tags.py` is the lock with tags' and the earlier locks' files, `tests/pins.py` the lock with pins', `tests/scan.py` the explorer's, `tests/once.py` those of a lock spent once |

## Terms

The terms: an opening, its commitment, a position, the short signature T and its exact length D, the
signer and the forger; for Legacy PQSB, component 0, the nonce component, and the subset components 1, 2 and 3. The solver's
source calls a position a gate and the commitments a pool.

## What is checked, and what is not

* Every script: within 201 operations and 10,000 bytes, at its expected byte and operation counts. The P2WSH
  scripts of the mainnet spends are rebuilt byte for byte from their commitments and keys.
* The figures, recomputed from the formulas: the correction delta, the forger's bound, the signer's tries, and the
  legacy rows. `python3 -m qsb2 count`.
* Spends of every lock: accepted by Bitcoin Core's consensus library and a model of the script, refused when
  changed, and mined on regtest.
* Not here: machine-checked proofs. A quantum attacker's search is not counted in the figures.
