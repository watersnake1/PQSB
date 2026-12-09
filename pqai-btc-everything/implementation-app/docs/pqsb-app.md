# A spend of PQSB from a local page

`tools/pqsb_app.py` is a small page on your own machine that walks through a spend of PQSB in either mode, at the
security level you choose: the lock, its funding and the spend. It shows the expected time to sign at that level on the
hardware you choose, or on this machine once measured. It runs this repository's own commands, unchanged, and shows
what they print.

```sh
solver/build.sh                                   # search_metal on a Mac, search with CUDA, or the CPU builds
(cd verifier && cargo build --release)            # the consensus library, which checks every transaction
python3 tools/pqsb_app.py                         # opens the page and prints its address
```

## In the terminal

`tools/pqsb_cli.py` asks the same steps in turn, in the terminal: the mode, the network, the hardware (or a measurement
of this machine), the level from a table of every level's expected time, the lock, the funding and the spend. On regtest
it offers a regtest node of its own, whose wallet of play coins pays the vault and mines its transactions
(`BITCOIN_BIN`, or the folder it asks for once and keeps); without it, its funding and spend hints are for your own regtest node. It runs the same
commands and lays the folder out the same way, so a lock begun on the page can be finished in the terminal, and the
other way round.

```sh
python3 tools/pqsb_cli.py                         # asks each step in turn; q quits
python3 tools/pqsb_cli.py --folder ~/pqsb/x       # picks up the lock in that folder where it stopped
python3 tools/pqsb_cli.py --regtest               # on regtest without asking; --mainnet on mainnet
```

`python3 tools/pqsb_cli.py --self-test --segwit-level 64 --legacy-level 92` runs both modes through it with scripted
answers on a throwaway regtest node, measuring this machine, paying when asked, mining the spend, then running again on
each folder: 0 failed on the same 4-core machine with `search_shani_cpu`.

## Choosing the mode, the level and the hardware

* **Mode.** *SegWit PQSB*, the P2WSH lock with tags over groups ([`tags.md`](tags.md)): ten levels from 64 to 95 bits; its address is an ordinary P2WSH address that any
  wallet pays, and its spend is standard, so any node relays it. *Legacy PQSB*, the legacy lock with four components:
  levels 92 to 140 bits; both of its transactions are nonstandard and go to a miner directly.
* **Level.** The classical forgery work in bits: a forger who holds the openings of one spend succeeds with chance at
  most 2^-level a try. A higher level takes more tries to sign.
* **Hardware.** The page gives the expected time to sign every level of the mode on each machine measured in
  `qsb2/estimates.py` (an RTX 5090; an M3 with its GPU and 8 CPU cores at once, the `--hybrid` search of `p2wsh spend` and
  `legacy spend`; 4 x86 cores with the SHA extensions), and on this machine. Times under a second are shown in s, ms or
  µs. "This machine, not measured yet" takes the rates of the build it has, named under the table (`search_metal` the
  M3's GPU alone, `search` the RTX 5090, `search_armsha_cpu` the M3's CPU alone, `search_shani_cpu` the x86 cores): the
  builder signs with one build, not with both at once. That holds until you press **Measure this machine**, which runs the search the spend will use for about 10 seconds
  (`p2wsh rate --seconds 10` or `legacy rate --seconds 10`), takes the rate it measured, and sets the hardware to this
  machine.

The time is an average, not a guarantee: the level's expected tries at the hardware's rates. The search is a matter of
luck, so a single spend can finish much sooner or take much longer: roughly half finish within 70% of the time shown,
and about one in twenty take three times as long or more. The page and the CLI say so above the table.

A new SegWit vault starts at level 80, a new Legacy vault at level 124. Levels under 80 bits suit a first try.

**A SegWit vault made before the lock with tags.** It holds SegWit PQSB's earlier lock, with pins
([`pins.md`](pins.md)), or the first one, with none. Such a lock is no longer made, and a vault that holds one works as
it did: it is listed with "earlier lock", it shows that lock's tries, times and spend size at its level, and it is
funded and spent as before. Nothing has to be done to it, and its coins are not affected. The page and the CLI tell the
kind of lock from `LOCK.json` itself; the vault's record, `LOCK.kind.txt`, is the same for both. An earlier lock cannot
be turned into a new one: to move its coins to the lock with tags, spend the vault to the address of a new vault. A
new vault always gets the lock with tags.

**Vaults.** Each payment takes a new vault, since a vault is spent once. A vault is a folder of its own in the vaults
folder (`~/pqsb` by default): **New vault** makes the next, `vault-01`, `vault-02` and so on, and the list shows every
vault there with its mode, level, network, amount and where it stands: its secrets are set up, it is funded, its spend
is built, or it is spent. A vault is spent once its spend is known to be mined: the regtest node mined it, or the check
on mainnet found it in a block (the vault keeps the spend's txid and block in `LOCK.spend.mined.txt`). Until then it
reads "spend built". Open one to go on with it. Once a vault's secrets are set up, its mode, network and level are fixed. The page opens the latest
vault not yet spent. In the terminal, `tools/pqsb_cli.py` lists the same vaults first (`--home` names another vaults
folder): a number goes on with one, `n` starts the next. `--hide-spent` leaves out the spent vaults, and `--show` picks
which to list from `setup`, `funded`, `built` and `spent`. A new vault starts with empty fields: an address or txid typed
for the last vault does not carry over. On the page, the three newest vaults shown (and always the open one)
are listed, the rest are in a dropdown under them, and Show filters the list by where each vault stands.

## The steps, SegWit PQSB

1. **Make the lock.** `p2wsh new` writes `LOCK.json`, mode 600, which holds the secrets, and prints the lock's
   address, which the page keeps in `LOCK.address.txt`. Back up the folder before you fund the lock.
2. **Fund the lock.** Send one payment to the lock's address from any wallet. Any amount works above the spend's fee,
   which is taken from it: the page says how much that is at 2 sat/vB. Give the page the payment's txid: **Find my
   payment** asks mempool.space for the transaction, which sends it the txid. To send nothing there, paste the raw
   transaction yourself instead. That transaction is the funding: the page keeps it as `FUND.hex`, and its output and
   amount in `FUND.outpoint.txt`.
3. **The spend.** Give the address to pay, or several (see below), and a fee in sat/vB, at least 1. The page sizes the
   spend for the addresses it pays,
   from the lock's own sizes: at most 1,180 vB to a P2WPKH address (1,065 vB at levels 77, 85 and 93; for an earlier
   lock, with pins, 1,061 to 1,125 vB), and 12 vB more to a
   P2WSH or Taproot address, and 31 vB (P2WPKH) or 43 vB (P2WSH, Taproot, a change vault) for each output past the
   first, so the fee never comes out under the rate you gave. `p2wsh spend` searches, checks the
   spend with the model and the consensus library, and writes `LOCK.spend.hex` only if both accept it. It refuses a
   fee under 1 sat/vB, which many nodes do not relay, before the search and again before it writes: the lock is then
   not spent, and the command can be run again (`--low-fee` writes such a spend all the same). The spend is then built,
   not sent: copy its hex and broadcast it, from a broadcast page such as <https://mempool.space/tx/push> or
   <https://blockstream.info/tx/push>, or with `bitcoin-cli sendrawtransaction` on a node of yours. **Check that it is
   mined** asks mempool.space, which sends it the spend's txid; once it is mined the vault is spent.

## Several addresses, and change to a new vault

A vault is spent whole. In step 3 of SegWit PQSB, **Add an address** pays more than one address, each with its amount
in sats. What is left after the amounts and the fee goes, as you choose, either to the one address whose amount is left
empty, or to **a new vault, as change**:

* The change never goes back to the vault being spent, and the page and the terminal refuse its address, as they
  refuse an address paid twice: a second spend of a vault's secrets would show more of them.
* The new vault is made when the spend is asked for, before the search, since its address is one of the spend's
  outputs: the next vault of the vaults folder, SegWit PQSB at the level of the vault spent (for an earlier lock, the
  nearest level of the lock with tags above it). Its folder holds `CHANGE.of.txt`, naming the vault whose change it
  takes, and that vault's folder `CHANGE.txt`, naming it. The change vault and the spend are one step: if the search
  does not finish, nothing is signed, and the next try takes the same change vault.
* Once the spend is built, it is the change vault's funding: its `FUND.hex`, with its output in `FUND.outpoint.txt`,
  as a payment to it would be. The list shows it funded, "change of" the vault spent, and step 3 of the vault spent
  names it with its amount. It can be spent once that spend is mined, with a spend of its own, about as large: the
  page refuses change too small to pay for that at 1 sat/vB, and asks first when that spend at the same rate would
  take more than half of it.
* Until its funding is known, a change vault takes no other payment, since a vault takes one: it shows no address,
  refuses a payment and the regtest wallet's, and is not the vault opened at the start. Should the vault spent build
  its spend without change after all, the change vault is free again, an ordinary vault.

In the terminal, `tools/pqsb_cli.py` asks for each address and its amount in turn: an amount left empty takes the rest,
and after an amount it asks for another address (`a`) or the rest to a new vault, as change (`c`).

Legacy PQSB pays one address, with no change: in a legacy signature the outputs come after the nonce the solver
searches, and its builds have room for one output only. To split a payment, use SegWit PQSB.

## The steps, Legacy PQSB

1. **Make the lock.** `legacy new` writes `LOCK.json`, mode 600.
2. **Fund the lock.** The lock is a bare script of about 10 kB, which no address can name, so a wallet cannot pay it
   directly. The page shows a deposit address instead: an ordinary P2WPKH address made for this lock, its key in
   `DEPOSIT.key.json` beside `LOCK.json`, mode 600. Send one payment to it, then give the page the payment's txid (found
   at mempool.space, or its raw transaction pasted) and a fee in sat/vB, 2 unless you change it: `legacy fundtx` builds the funding transaction, all of the payment less the fee
   to the lock, signed with the deposit key, and runs the consensus library. Under Advanced, the funding can instead
   come from a coin of yours directly: unsigned for your wallet to sign, or signed with a key file of yours.
3. **The spend.** Give your address and a fee in sat/vB; the spend is sized for the address in the same way, at most
   1,750 bytes at level 124 to a P2WPKH address (1,748 to 1,754 across the levels). `legacy spend` searches, checks the spend with the model and
   the consensus library, and writes `LOCK.spend.hex` only if both accept it. Submit the funding to a miner directly,
   and the spend once the funding is mined: a miner's service that takes nonstandard transactions, such as
   [MARA Slipstream](https://slipstream.mara.com/). The page links it when Legacy PQSB is chosen.

**A damaged vault.** Every file of a vault must be about the lock that is in its folder. A vault is damaged when its
`LOCK.json` is missing, cannot be loaded as the signer loads it, or is for another network; when its record,
`LOCK.kind.txt`, is missing, cannot be read, or names another level than the lock's; or when another file is not about
that lock: the saved address, a funding transaction or outpoint that does not pay it, an unsigned funding that does not
pay it, a spend that is not its spend, a mined mark of another spend. A file restored from another vault's backup is
the usual cause. A damaged vault is listed as damaged and is not the vault opened at the start. Opened, it says which
file is wrong, shows no steps and no address to pay, and nothing is run or written in its folder; new secrets are never
made beside an earlier vault's files. Restore the file from your backup, or open another vault.

The address the page and the terminal show for a SegWit vault is always computed from the lock in the folder at that
moment, never read from `LOCK.address.txt`; the deposit address of a Legacy vault is computed from its key in the same
way. For this the page reads the open vault's files once at every refresh, once a second, `LOCK.json` among them,
and compares their contents, so a file put in place of another is noticed whatever its date and size. The other vaults of
the list are read when one of their files looks changed.

**A lock that has its spend.** `LOCK.json` records its spend. A vault whose lock has one takes no payment and shows no
address, with or without `LOCK.spend.hex` in the folder: a folder restored with the lock alone reads "spend built", and
the page shows the spend as the lock keeps it, and its actions (mining it on the regtest node, the mainnet check) use
that same copy.

**What is signed is what was agreed to.** The page hands the signer the funding's txid and output along with the file:
`p2wsh spend --outpoint TXID:N --amount SATS` and `legacy spend --outpoint TXID:N`. The signer reads the funding file
itself and signs nothing if it is not that transaction. A step's result is kept only if it pays the lock that is in the
folder when the step ends.

**A payment that pays the vault more than once.** A vault is spent once, so of two outputs of one transaction that
pay the same vault, one can be spent and the other stays locked for good: a second spend would show more of the vault's
secrets. The page asks first, naming the outputs and their amounts, and on agreement goes on with the largest; the
terminal version asks the same. The answer names the transaction and the output it was given for: it is kept in
`FUND.output.txt`, so it is asked once for a transaction, and asked before the spend for a funding file that was put in
the folder by hand; an answer given for one output is never taken for another. `legacy spend` refuses such a funding
unless `--output N` names the output to spend; `p2wsh spend` takes the output named by `--outpoint`. The security of
the output that is spent is the vault's level, unchanged. A deposit address paid twice is refused as before: its key is
an ordinary one, and the coins stay yours.

On mainnet, step 2 of Legacy PQSB says what the two transactions cost: the funding transaction and the spend, with
their sizes at the vault's level and their fees at 2 sat/vB (about 20,154 and 3,500 sats at level 124), and the least
deposit that covers the funding's fee and the 10,000 sats the vault must hold (30,154 sats at that rate).

On mainnet, **Go on to the spend** first asks mempool.space whether the funding is mined, which sends it the funding's
txid. If it is not mined yet, or the check gets no answer, the page stays on step 2 and says so, with **Check again**
and **Go on anyway**. The funding and the spend of Legacy PQSB are shown as hex to copy and submit to a miner. Under a
built spend, **Check that it is mined** asks the same of the spend. The CLI asks both: after the funding, whether to
check that it is mined or go on without the check, and for a vault whose spend is built, chosen again from the list,
whether to check the spend.

What to fix in a field shows under that field, in a sentence: a missing address, an address of the other network, a txid
mempool.space does not know, a fee under 1 sat/vB. The fee fields start at 2 sat/vB.

**The regtest node.** On regtest, given the folder that holds `bitcoind`, the page can start a regtest node of its own
with a wallet of play coins: **Pay from the regtest wallet** pays the vault, mines the payment and takes it as the
funding (for Legacy PQSB it then builds the funding from the deposit), and the button under a built spend sends
it to the node and mines it; a Legacy spend whose funding is not mined yet is mined in one block with it. Step 3 and the
vault list then say that the spend is mined, and in which block. When the
funding arrives, the page stays on step 2 and says what happened (the vault's funding and its amount, or the funding
transaction built for Legacy PQSB); **Go on to the spend** opens step 3, and for Legacy PQSB mines the funding on the
node first. On regtest the page funds a vault from this node only, so step 2 does not show the fields for a payment
from another wallet; to use a regtest node of your own, use the CLI, which gives the commands to pay and mine by hand. In step 3 the address to pay to is
filled with one of the regtest wallet; change it to pay elsewhere. The node keeps its chain and wallet in `.regtest-node` in
the vaults folder, so a regtest vault funded today can be spent after a restart; it stops when the page stops.
The folder that holds `bitcoind` is kept too, in `~/.config/pqsb/settings.json`, so the page and the CLI ask for it
once; `BITCOIN_BIN`, when set, is used instead.
The CLI offers the same node on regtest, once the vault's secrets are set up: it pays from the wallet, mines the
funding, and sends and mines the spend. The page and the CLI share it: when one of them already runs the node of the
same vaults folder, the other uses it and leaves it running, and the one that started it stops it. A node of another
vaults folder holds its port (18781), so the other goes on without a node, to pay and mine by hand.

Mainnet vault creation runs the native verifier on one valid and one invalid witness before generating secrets.
Legacy mainnet vaults use the published lengths for the selected level. Custom test lengths remain available on regtest.

A lock is spent once. The app and CLI reserve the same vault file while signing. On mainnet,
the spend requires a passing consensus verifier. A successful signer saves the transaction and its txid together
in the private lock file before publishing the spend hex. If publication is interrupted, retrying restores that
exact transaction without signing again. An older vault with an existing spend file or spent marker also refuses
to sign. Keep the vault on a local filesystem and use a single working copy. A second copy of the secrets or an
old backup cannot see changes made to the first; never sign again from it. Upgrade every signer that uses the vault.

The SegWit signer checks the supplied funding transaction, output index, lock script and amount before the
search. The page asks for confirmation if the fee exceeds 150 sat/vB or half the coin. The CLI wizard also
asks about these fees. On mainnet the page asks before spending funding it has not observed mined.
If that payment is replaced, the signed spend cannot be used with the replacement.

On Windows, access to the vault depends on its filesystem ACL. Use a folder private to your account.
During signing, native solver jobs containing secrets are stored beside the private lock in a per-lock
directory. After an interrupted search, the next signer for that lock clears its stale jobs.

Wallet actions use the vault displayed when the action starts. Wait for a running build before switching vaults
or changing settings. The mined indicator records the last confirmation reported by the status service. Check
again to update it after a reorg; an unavailable service leaves the last observation intact.

## The Explorer tab

The Explorer tab shows every PQSB transaction on mainnet: the explorer of [`explorer.md`](explorer.md), the same page as
its website, inside the builder. Its data is the explorer's `index.json`, which `python3 -m qsb2 scan` writes
([`explorer.md`](explorer.md)):

* The tab reads `https://quantum.espressosys.com/index.json`. To read another https:// address, or an `index.json` on
  this computer from a scanner of your own, set `PQSB_EXPLORER_INDEX` before starting the tool.
* The builder downloads the index when you open the tab or press **Refresh**, never before. It keeps the last copy and
  asks with its ETag and date, so an index that has not changed comes back as a short "not modified". If the address
  does not answer, the tab shows the last copy and says so.
* Everyone downloads the same whole index, so the server that holds it does not learn which transaction you look at.
* For a mainnet vault, **View this vault's funding** and **View this vault's spend** open the tab on those
  transactions.
* The index comes from elsewhere, so the tab keeps it away from your vault. The page runs in a sandboxed frame, in an
  origin of its own. It cannot read the builder's page or authenticate to its API. Fetch and form submission are blocked;
  ordinary external explorer links can open a new tab. It opens with a key of its own, which opens that page and nothing else. Before drawing, it keeps
  only the index's fields of the expected types, and it escapes every value it writes.

## The How it works tab

The How it works tab is an interactive explainer of SegWit PQSB: a toy model with a small pool of secrets, gates and
their length limits, stepped through beside the script a node runs, then the full toy for the owner and an adversary.
It is [`tools/explainer.html`](../tools/explainer.html), served by the builder with its fonts written in; it loads
nothing from outside this computer. Its sandboxed frame uses a separate display key and reports only its content height.
The page loads it at the start, so the tab opens at once; the Explorer tab still
downloads its index only when opened.

## What the page does and does not do

* It runs `python3 -m qsb2` with `p2wsh new`, `spend`, `demo` and `rate`, or `legacy new`, `fundtx`, `spend`, `demo`
  and `rate`, with the values you enter, and nothing else.
* The local backend checks the network stored in the lock. It commits the Legacy deposit key to disk before showing its address.
  If address publication is interrupted, the same key restores the same address on retry. Only the address goes to the browser.
* It listens on 127.0.0.1 only, requires the printed session token for the wallet and API, and answers
  only to the host names 127.0.0.1 and localhost. Its page cannot be framed by another site, and the Explorer tab,
  which shows downloaded data, never gets the token (see above).
* It does not submit anything to a node or a miner, but for its own regtest node. It reaches the network only when you
  ask: **Find my payment** asks mempool.space for one transaction by its txid, the checks that the funding or the spend
  is mined ask it for that transaction's status, and the Explorer tab downloads the explorer's index
  (`PQSB_EXPLORER_INDEX`).
* Back up the folder after making the lock and the deposit address: without `LOCK.json` the locked coins cannot be
  spent, and without `DEPOSIT.key.json` a payment to the deposit address cannot be moved on.

## Checked

`python3 tools/pqsb_app.py --self-test --segwit-level 64 --legacy-level 92`, on a regtest node of Bitcoin Core 28.1
(with `BITCOIN_BIN` set), through the page's own calls, on a 4-core x86 machine with the CPU build (`search_shani_cpu`): a
request without the token and one for another host name refused; the estimate and the table for SegWit level 80 on
the M3's GPU, and a level of the other mode refused. Then for each mode: the lock made with mode 600, its folder
keeping the lock's mode and level; for SegWit the lock's own regtest P2WSH address paid and taken as the funding, and
no deposit address; for Legacy the deposit address, its key file mode 600, and the funding from it accepted by the
consensus library; the spend found by `search_shani_cpu` in a few seconds, accepted by the model
and the consensus library, the SegWit spend accepted by the mempool under the default relay rules, and mined; a
second spend refused; and this machine's rates measured and taken by the estimate; the vault listed with its spend
built, and, once the page's own node has mined the spend, as spent with the spend's block. 0 failed. The page was also opened
in a browser in both modes. The default levels (`--legacy-level 124`) need a GPU build to finish quickly.
