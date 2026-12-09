"""python3 -m qsb2 ...: SegWit PQSB (the P2WSH lock with tags over groups) and Legacy PQSB, at the levels of the README.

    count                                    level 80 of SegWit PQSB against its expected figures, and every level's figures
    check-mainnet                            the spends of the first P2WSH lock on mainnet, rebuilt and checked from public data

    p2wsh new LOCK.json [--level 80] [--network N]   a lock with fresh secrets; prints the address to fund
    p2wsh spend LOCK.json --outpoint TXID:V --amount SATS --to ADDR --fee SATS [--funding FUND.hex]
                [--solver PATH | --python | --hybrid]   search, check, write LOCK.spend.hex for your own node to
                                             broadcast; a fee under 1 sat/vB is refused (--low-fee writes it all the same)
    p2wsh demo [--level 80] [--real] [--solver PATH | --python | --hybrid] [--pins]   funded, spent, relayed and mined on
                                             regtest; test limits unless --real; --pins: the earlier lock with pins,
                                             which is still spent
    p2wsh rate [--solver PATH] [--hybrid]    the solver's rate here, and the time to sign at each level

    legacy new LOCK.json --level 124 [--D 58] [--network N]   the legacy lock with four components
    legacy fundtx LOCK.json --input TXID:V --input-sats S --value V --change ADDR --fee F [--key KEY.json --prev PREV.hex]
    legacy spend LOCK.json --funding FUND.hex --to ADDR --fee F [--output N | --outpoint TXID:N] [--solver PATH | --python | --hybrid]
    legacy demo [--level 124] [--D 58] [--solver PATH | --python | --hybrid]   funded, spent and mined on regtest
    legacy rate [--solver PATH] [--quick] [--hybrid]   the search's rates here (Python's, or the solver's), and the time to sign at each level

    scan [--from HEIGHT] [--index explorer/index.json] [--follow] [--interval S] [--mempool] [--datadir DIR | --cookie FILE] [--rpc-url URL]
         [--source node | esplora] [--esplora-url URL ...]
                                             the explorer: every PQSB transaction in your own node's blocks (or, with
                                             --source esplora, in blocks from public APIs, checked here), written to a
                                             JSON index for explorer/index.html (docs/explorer.md)

--D sets T's length in the legacy components, one value or one a component: a low-work setting for tests, far below
the level's security. The legacy lock with four components is searched by the solver in solver/ when one is built
(--solver PATH names one), else, or with --python, in Python on every core. Unless --solver names it, the CPU build
without the SHA-256 instructions (search_cpu) is not used on a CPU that has them: Python's hashlib uses them, and the
Python search is faster there.

Without --solver, the SegWit commands search with the GPU build if one is built, else with a CPU build. Where a GPU
build and a CPU build with the SHA-256 instructions are both built, a search expected to take 2^30 tries or more first
runs each for about half a second and takes the faster (solver.segwit_solver), and so does p2wsh rate: on a MacBook
M3 that is search_armsha_cpu, not search_metal. The legacy commands are not changed by this.

`p2wsh new` makes the lock with tags (qsb2/p2wsh_tags.py). `p2wsh spend` also spends a LOCK.json of the earlier locks,
with pins or with none, that was funded before: those are no longer made.

--hybrid, on p2wsh spend, demo and rate and on legacy spend, demo and rate: a GPU build of the solver (search_metal,
else search) and a CPU build (search_armsha_cpu, search_shani_cpu, else search_cpu) at the same time, each on its own
part of the search (docs/hybrid.md). With it --solver names the GPU build and --cpu-solver the CPU build; --cpu-threads
sets the CPU build's threads (every core by default); on the legacy commands --cpu-share sets the part of each subset
component's ranks the CPU build takes (measured at the start by default). rate --hybrid prints each solver's rate alone,
both at once and their sum. Without --hybrid every command searches as before.

LOCK.json holds the secrets: it is written with mode 600 and must never be committed or shared. A lock is spent
once: the tools refuse a second, different spend, which would show more openings.
"""
import argparse
from contextlib import contextmanager
import hashlib
import json
import math
import os
import re
import sys
import tempfile
import time

from . import check, ecc, estimates, hybrid, legacy, legacy_four, legacy_four_solver, model, p2wsh, p2wsh_pins, p2wsh_tags, predicate as pr, scan, solver
from .script import hash160, parse, push_value
from .tx import Tx, Input, parse_tx, script_of_address, p2wsh_address, dust, HRP

ROOT = check.ROOT
P2WSH_LEVELS = [str(b) for b in sorted(p2wsh_tags.LEVELS)]
LEGACY_LEVELS = [str(b) for b in sorted(legacy_four.LEVELS)]


def _sync_directory(path):
    if os.name == 'posix':
        fd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
        try: os.fsync(fd)
        finally: os.close(fd)


BUSY_WAIT = 20.0                # seconds a finished write waits for another program to let go of the file (Windows)


def _retry_busy(move, wait=None, pause=0.05):
    """Windows refuses a rename onto a file that another program holds open at that instant: a virus scanner, a backup
    tool, the builder's page reading a vault. They let go within moments, so the rename is tried again for a while
    before a finished search is given up for it."""
    end = time.monotonic() + (BUSY_WAIT if wait is None else wait)
    while True:
        try:
            return move()
        except OSError as e:
            busy = isinstance(e, PermissionError) or getattr(e, 'winerror', None) in (5, 32, 33)
            if not busy or time.monotonic() >= end: raise
            time.sleep(pause)


def _move_windows(tmp, path):
    import ctypes
    from ctypes import wintypes
    move = ctypes.WinDLL('kernel32', use_last_error=True).MoveFileExW
    move.argtypes = (wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD)
    move.restype = wintypes.BOOL
    # Same-directory rename with MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH.
    if not move(os.fsdecode(tmp), os.fsdecode(path), 0x1 | 0x8):
        raise ctypes.WinError(ctypes.get_last_error())


def _publish_private_file(tmp, path):
    if os.name == 'nt':
        _retry_busy(lambda: _move_windows(tmp, path))
    else:
        os.replace(tmp, path)
        _sync_directory(path)


def _atomic_private_write(path, text):
    fd, tmp = tempfile.mkstemp(prefix='.pqsb-', dir=os.path.dirname(os.path.abspath(path)))
    try:
        with os.fdopen(fd, 'w') as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        _publish_private_file(tmp, path)
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


def _write_secret(path, d, new=True):
    text = json.dumps(d, indent=1)
    if not new:
        _atomic_private_write(path, text)
        return
    if os.path.lexists(_spend_path(path)):          # an earlier lock's spend: the new lock could never be spent beside it
        sys.exit(f'{_spend_path(path)} is there, the spend of an earlier lock: make the new lock in a folder of its own')
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        f.write(text)
        f.flush()
        os.fsync(f.fileno())                # on the disk before its address is shown: the lock may be funded at once
    _sync_directory(path)


def _spend_path(path):
    return os.path.splitext(path)[0] + '.spend.hex'


@contextmanager
def _signing_lock(path):
    # This file stays in place. The OS releases its lock when the process exits.
    fd = os.open(path + '.signing.lock', os.O_CREAT | os.O_RDWR, 0o600)
    try:
        if os.name == 'nt':
            import msvcrt
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as e:
        os.close(fd)
        raise SystemExit('cannot reserve this vault for signing (another signer may be active)') from e
    try:
        yield
    finally:
        os.close(fd)


def _sign_once(a, build):
    path = os.path.realpath(a.file)
    out = _spend_path(path)
    with _signing_lock(path):
        with open(path) as f: d = json.load(f)
        if d.get('spent_by'):
            if d.get('spend_hex') and not os.path.lexists(out):
                # The vault commit succeeded but publishing the output was interrupted.
                _atomic_private_write(out, d['spend_hex'] + '\n')
                sys.exit(f'restored the previously committed spend to {out}; no new spend was built')
            sys.exit(f"this lock already has a spend, {d['spent_by']}: a second would show more openings")
        if os.path.lexists(out):
            sys.exit(f'{out} already exists: refusing to sign again, even without a spent marker')
        with solver.signing_jobs(path):
            tx = build(a, d)
        raw = tx.serialize().hex()
        # Commit the spend and its recovery copy together, before the GUI or CLI can see an output.
        d.update(spent_by=tx.txid(), spend_hex=raw)
        _write_secret(path, d, new=False)
        _atomic_private_write(out, raw + '\n')
        return out, tx.txid()


# ---------------------------------------------------------------- count and the mainnet check
def cmd_count(a):
    lk = p2wsh_tags.TagLock.level(80)
    print('SegWit PQSB, the P2WSH lock with tags over groups, level 80: 113 commitments, 8 positions in 3 groups, D = 56 then 7 x 59 [built]')
    print(f'  {len(lk.script):,} bytes, {lk.ops()} operations (expected: 2,686 and 201)')
    print(f'  signer: 2^{math.log2(lk.owner_tries()):.3f} tries a spend, with at most {lk.cutoff} arrangement left (expected: about 2^27.46)')
    print(f'  forger: 2^{math.log2(lk.forgery_bound()):.3f} a try (expected: 2^-80.00)')
    print(f'  the correction delta: 2^{math.log2(pr.delta(58)):.3f} at 58 bytes, 2^{math.log2(pr.delta(59)):.3f} at 59 '
          f'(expected: 2^-90.197 and 2^-82.304)')
    print('\nSegWit PQSB levels: the lock with tags [built]; times at the rates of qsb2/estimates.py, measured on this lock [estimate]')
    print('  level  positions  commitments  schedule      joins  cap  lengths                         bytes  signer      forger a try  RTX 5090        MacBook M3, --hybrid')
    for b in sorted(p2wsh_tags.LEVELS):
        lk = p2wsh_tags.TagLock.level(b); g, m = estimates.p2wsh(lk)
        print(f'  {b:<5}  {lk.h:<9}  {lk.n:<11}  {lk.sched:<12}  {lk.sizes:<5}  {lk.cutoff:<3}  {" ".join(map(str, lk.D)):<30}  {len(lk.script):,}  2^{math.log2(lk.owner_tries()):5.2f}    '
              f'2^{math.log2(lk.forgery_bound()):7.2f}     {estimates.when(g):<15} {estimates.when(m)}')
    print('\nThe earlier SegWit PQSB, the lock with pins: no longer made, still spent [built]; times at the same rates [estimate]')
    print('  level  positions  commitments  pins  lengths                         bytes  signer      forger a try  RTX 5090        MacBook M3, --hybrid')
    for b in sorted(p2wsh_pins.LEVELS):
        lk = p2wsh_pins.PinLock.level(b); g, m = estimates.p2wsh(lk)
        print(f'  {b:<5}  {lk.h:<9}  {lk.n:<11}  {lk.k:<4}  {" ".join(map(str, lk.D)):<30}  {len(lk.script):,}  2^{math.log2(lk.owner_tries()):5.2f}    '
              f'2^{math.log2(lk.forgery_bound()):7.2f}     {estimates.when(g):<15} {estimates.when(m)}')
    print('\nLegacy levels: four components [built]; times [estimate]')
    print('  level  D                 t          K    scalars           bytes  ops  signer: total = nonce, subsets               forger    RTX 5090        MacBook M3, --hybrid')
    for b in sorted(legacy_four.LEVELS):
        lk = legacy_four.Lock.level(b); f = lk.figures(); g, m = estimates.four(lk)
        tt = ', '.join(f'2^{math.log2(x):.2f}' for x in f['tries'])
        print(f'  {b:<5}  {str(lk.D):<17} {str(lk.t):<10} {lk.K:<4} {str(lk.Ns):<17} {len(lk.script):,}  {lk.ops()}  '
              f'2^{f["log2_tries"]:.2f} = {tt}   2^{f["forgery"]:.2f}  {estimates.when(g):<15} {estimates.when(m)}')


MAINNET_P2WSH = (('p2wsh-funding.hex', 'p2wsh-spend.hex'),              # block 978,245
                 ('p2wsh-2-funding.hex', 'p2wsh-2-spend.hex'))          # block 978,324


def cmd_check_mainnet(a):
    """Every P2WSH spend on mainnet that mainnet/ holds, checked from its two transactions alone."""
    bad = 0
    for k, (f, s) in enumerate(MAINNET_P2WSH, 1):
        print(f'mainnet spend {k} of {len(MAINNET_P2WSH)}')
        bad += _check_mainnet_one(f, s)
    print('RESULT:', f'matches the first version of the P2WSH lock ({len(MAINNET_P2WSH)} spends)' if not bad else 'MISMATCH')
    return 1 if bad else 0


def _check_mainnet_one(fund_file, spend_file):
    d = os.path.join(ROOT, 'mainnet')
    fund_hex = open(os.path.join(d, fund_file)).read().strip()
    spend_hex = open(os.path.join(d, spend_file)).read().strip()
    fund, tx = parse_tx(bytes.fromhex(fund_hex)), parse_tx(bytes.fromhex(spend_hex))
    ok = True

    def say(name, good, detail=''):
        nonlocal ok
        ok &= bool(good)
        print(f"  {'ok  ' if good else 'FAIL'} {name}" + (f'   [{detail}]' if detail else ''))
    inp = tx.inputs[0]; wit = inp.witness; script = wit[-1]
    amount, spk = fund.outputs[inp.vout]
    print(f'spend {tx.txid()}, funding {fund.txid()}:{inp.vout}')
    say('the funding is the output the spend names', inp.txid == fund.txid())
    say(f'the witness script hashes to that output\'s program, {amount:,} sats', spk == b'\x00\x20' + hashlib.sha256(script).digest())
    items = list(parse(script))
    coms = [push_value(o, it) for o, it in items[:88]][::-1]          # pushed C_88 first: C_1 .. C_88 in order
    pub = push_value(*items[-2])
    say('the script is the first version\'s, rebuilt from its 88 commitments and its key, with the clamp it had',
        p2wsh.script_of(coms, pub, p2wsh.LIMITS, clamp=True) == script,
        f'{len(script):,} bytes')
    good, why, peak = model.run(script, wit[:-1], tx, 0, amount, legacy=False)
    say('the model runs all 41 signature checks and accepts', good, why)
    lens = []
    for i in range(10):
        T, A, S, B, j = wit[1 + 5 * (9 - i):1 + 5 * (10 - i)]
        rT, rS = ecc.parse_der(T), ecc.parse_der(S)
        lens.append(len(T))
        say(f'position {i}: opening and T on the fixed r, T of {len(T)} bytes', rS[0] == pr.r and rT[0] == pr.r and len(T) == p2wsh.LIMITS[i])
    say('relay rules for P2WSH', not model.p2wsh_relay_rules(wit))
    c = check.consensus(spend_hex, fund_hex, inp.vout)
    say('Bitcoin Core\'s consensus library', c is not False, 'verifier/ not built' if c is None else '')
    print(f'  T at positions 0 to 9: {lens}; locktime {tx.locktime:,}, sequence {inp.sequence:#x}; vsize {tx.vsize():,}, '
          f'fee {amount - sum(v for v, _ in tx.outputs):,} sats')
    return 0 if ok else 1


# ---------------------------------------------------------------- the P2WSH lock
def _p2wsh_lock(level, test=False, pins=False):
    """SegWit PQSB's lock, with tags over groups, at a level of p2wsh_tags.LEVELS. pins=True: the earlier lock with
    pins at that level of p2wsh_pins.LEVELS, for a demo on regtest that such a lock is still spent."""
    if pins: return p2wsh_pins.PinLock.level(int(level), test=test)
    return p2wsh_tags.TagLock.level(int(level), test=test)


def _p2wsh_words(lock):
    """A SegWit lock's layout in words: the tags or pins it has."""
    kind = p2wsh_tags.kind_of(lock)
    if kind == 'tags': return f'{lock.h} positions in {lock.groups} groups with a tag each (schedule {lock.sched}, joins {lock.sizes}, cap {lock.cutoff})'
    return f'{lock.h} positions, {lock.k} pinned' if kind == 'pins' else f'{lock.h} positions, no pins'


def _require_mainnet_verifier(network):
    if network == 'main':
        try: check.require_verifier()
        except ValueError as exc: sys.exit(str(exc))


def cmd_p2wsh_new(a):
    if os.path.exists(a.file): sys.exit(f'{a.file} exists: one file a lock, and a lock is funded once')
    if a.test_limits and a.network == 'main': sys.exit('--test-limits gives almost no security: not on mainnet')
    _require_mainnet_verifier(a.network)
    lock = _p2wsh_lock(a.level, test=a.test_limits)
    _write_secret(a.file, p2wsh_tags.to_json(lock, a.network))
    print(f'{a.file}: {lock.n} commitments, {_p2wsh_words(lock)}, {len(lock.script):,} bytes, {lock.ops()} operations, limits {list(lock.D)}')
    print(f'fund once: {p2wsh_address(a.network, lock.script)}')


def _pair(a):
    """The two solvers of --hybrid and its settings (dict: gpu, cpu, cpu_share, cpu_threads), or None without it. The
    flags that only mean something with --hybrid are refused without it, so that none is passed over in silence."""
    share, threads = getattr(a, 'cpu_share', None), getattr(a, 'cpu_threads', None)
    extra = [f for f, v in (('--cpu-solver', getattr(a, 'cpu_solver', None)), ('--cpu-share', share), ('--cpu-threads', threads))
             if v is not None]
    if not getattr(a, 'hybrid', False):
        if extra: sys.exit(f'{", ".join(extra)}: only with --hybrid')
        return None
    if getattr(a, 'python', False): sys.exit('--hybrid runs two builds of the solver at once: not with --python')
    if share is not None and not 0 <= share <= 1: sys.exit('--cpu-share is the part of the ranks the CPU build takes: from 0 to 1')
    if threads is not None and threads < 1: sys.exit('--cpu-threads is at least 1')
    gpu, cpu = hybrid.pair(a.solver, a.cpu_solver)
    return dict(gpu=gpu, cpu=cpu, cpu_share=share, cpu_threads=threads)


def _pair_names(pair):
    return f'{os.path.basename(pair["gpu"])} and {os.path.basename(pair["cpu"])} at once'


def _not_counted(fig):
    """The line on the runs of a hybrid search that were stopped before their DONE: their tries are in no counted figure."""
    runs, least, est = hybrid.not_counted(fig)
    if not runs: return '  no run was stopped before its DONE: the counted tries are all the tries'
    return (f'  not counted: the tries of {runs} run(s) that were stopped before DONE, which the solver did not report. At '
            f'least {least:,} [lower bound: each run\'s last progress line], '
            + (f'about {est:,} [estimate: a rate times each run\'s time]' if est is not None else
               'and no estimate, since no rate is known for one of them'))


def pay_outputs(tos, amount, fee, network, own=()):
    """The outputs [(sats, script)] of a spend of `amount` sats with this fee, in the order given, from --to values:
    ADDRESS:SATS pays that many, a bare ADDRESS takes the rest. At most one takes the rest; with none, the amounts and
    the fee must add up to the coin exactly, so that nothing is left over to the fee unasked. `own`: the scripts the
    coin is locked by. A spend never pays them: a second spend of a lock would show more of its openings. SystemExit
    says what is wrong."""
    if isinstance(tos, str): tos = [tos]
    if not tos: raise SystemExit('--to: at least one address to pay')
    outs, rest = [], None
    for t in tos:
        addr, sep, sats = str(t).strip().partition(':')            # an address has no colon
        try: spk = script_of_address(addr, network)
        except (ValueError, IndexError, OverflowError): raise SystemExit(f'--to {t}: not an address of {network}') from None
        if spk in own: raise SystemExit(f'--to {addr}: the address of the coin this spend takes. A lock is spent once: pay any '
                                        'change to a new lock')
        if any(s == spk for _, s in outs): raise SystemExit(f'--to {addr}: named twice; give it one output with the sum')
        if not sep:
            if rest is not None: raise SystemExit('--to: one address only may take the rest; give the others :SATS')
            rest = len(outs); outs.append((None, spk)); continue
        if not sats.isdigit() or int(sats) <= 0: raise SystemExit(f'--to {t}: the amount after the colon is in sats, above 0')
        outs.append((int(sats), spk))
    paid = sum(v for v, _ in outs if v is not None)
    if rest is not None: outs[rest] = (amount - fee - paid, outs[rest][1])
    elif paid + fee != amount:
        raise SystemExit(f'the outputs ({paid:,} sats) and the fee ({fee:,}) do not add up to the coin\'s {amount:,} sats: '
                         'name one address without an amount to take the rest')
    for i, (v, spk) in enumerate(outs):
        if v < dust(spk): raise SystemExit('the fee leaves too little to pay out' if i == rest else
                                           f'--to: an output of {v:,} sats is under the {dust(spk)} sats nodes relay')
    return outs


def p2wsh_build_spend(lock, network, outpoint, amount, to, fee, how=None, log=print, pair=None):
    """The spend of the coin outpoint, of `amount` sats, found by the search. to: an address, paid all but the fee, or
    a list of outputs [(sats, script)], their sum and the fee the whole coin. The outputs enter the signature only
    through the digest of them all (BIP 143), so their number changes nothing in the search."""
    txid, vout = outpoint.split(':')
    outs = pay_outputs(to, amount, fee, network) if isinstance(to, str) else list(to)
    if sum(v for v, _ in outs) + fee != amount: raise SystemExit('the outputs and the fee do not add up to the coin')
    tx = Tx(2, 0); tx.inputs.append(Input(txid, int(vout)))
    tx.outputs = outs
    if pair:
        sol, fig = hybrid.search_p2wsh(lock, tx, amount, pair['gpu'], pair['cpu'], log=log, cpu_threads=pair['cpu_threads'])
        by = ', '.join(f'{n} {t:,}, started {fig["runs"][n]} time(s)' for n, t in fig['tries_by'].items())
        log(f'  found by {fig["winner"]}, of {_pair_names(pair)}, in {fig["seconds"]:,.0f} s: {fig["tries"]:,} tries counted, those '
            f'of the runs that ended by themselves ({by})')
        log(_not_counted(fig))
        tx.search_figures = fig
    elif how == 'python':
        sol, tries = lock.search(tx, amount)
        log(f'  found by Python after {tries:,} tries')
    else:
        path = how or solver.segwit_solver(lock, log=log)
        if not path: raise SystemExit('no solver: run solver/build.sh, or --python for test limits')
        sol, tries, secs = solver.search(lock, tx, amount, path, log=log)
        log(f'  found by {os.path.basename(path)}: {tries:,} tries in {secs:,.0f} s')
    tx.inputs[0].witness = lock.witness(tx, amount, sol)
    return tx


def _low_fee(fee, vsize):
    return (f'not written: a fee of {fee:,} sats is under 1 sat/vB for this spend of {vsize:,} vB, and many nodes relay nothing '
            f'below that. The lock is not spent: run it again with --fee {vsize:,} or more (--low-fee writes it as it is).')


def _p2wsh_coin(a, lock):
    """The coin to spend, checked here before the search, which uses the lock up: the outpoint by its looks, the amounts
    above 0 and, with --funding, that transaction against the outpoint and its output against this lock and --amount.
    A spend of a coin that does not exist can never be mined, and the lock would be spent on it all the same."""
    m = re.fullmatch(r'([0-9a-fA-F]{64}):(\d{1,6})', a.outpoint)
    if not m: sys.exit('--outpoint is TXID:OUTPUT: a txid of 64 hex characters, and the number of its output')
    if a.amount <= 0 or a.fee <= 0: sys.exit('--amount and --fee are in sats, above 0')
    if not a.funding: return
    try: f = parse_tx(bytes.fromhex(open(a.funding).read().strip()))
    except (ValueError, IndexError): sys.exit(f'{a.funding} is not a transaction, as hex')
    if f.txid() != m.group(1).lower(): sys.exit('--funding is not the transaction of --outpoint')
    v = int(m.group(2))
    if v >= len(f.outputs) or f.outputs[v] != (a.amount, b'\x00\x20' + hashlib.sha256(lock.script).digest()):
        sys.exit('that output of the funding transaction does not pay this lock the amount of --amount')


def cmd_p2wsh_spend(a):
    out, txid = _sign_once(a, _build_p2wsh_spend)
    print(f'{out}: spend {txid}. Broadcast it from your own node.')


def _build_p2wsh_spend(a, d):
    if d['network'] == 'main' and not a.funding:
        sys.exit('mainnet spend requires --funding and a built consensus verifier')
    _require_mainnet_verifier(d['network'])
    lock = p2wsh_tags.from_json(d)                  # the lock with tags, or an earlier lock that was funded before
    if p2wsh_tags.kind_of(lock) != 'tags':
        print(f'{a.file}: an earlier SegWit PQSB lock ({_p2wsh_words(lock)}): no longer made, spent as before')
    _p2wsh_coin(a, lock)
    pair = _pair(a)
    outs = pay_outputs(a.to, a.amount, a.fee, d['network'], own=(b'\x00\x20' + hashlib.sha256(lock.script).digest(),))
    most = lock.spend_vsize([s for _, s in outs]) if hasattr(lock, 'spend_vsize') else 0   # before the search, which can be long
    if a.fee < most - 1 and not a.low_fee: sys.exit(_low_fee(a.fee, most))
    if len(outs) > 1: print(f'paying {len(outs)} outputs: ' + ', '.join(f'{v:,} sats' for v, _ in outs) + f'; fee {a.fee:,}')
    tx = p2wsh_build_spend(lock, d['network'], a.outpoint, a.amount, outs, a.fee, 'python' if a.python else a.solver, pair=pair)
    good, why, _ = model.run(lock.script, tx.inputs[0].witness[:-1], tx, 0, a.amount, legacy=False)
    c = check.consensus(tx.serialize().hex(), open(a.funding).read().strip(), tx.inputs[0].vout) if a.funding else None
    print(f'model: {why}; consensus library: {_yes(c) if a.funding else "not run (no --funding)"}; '
          f'relay rules: {model.p2wsh_relay_rules(tx.inputs[0].witness) or "all hold"}; vsize {tx.vsize():,}')
    if d['network'] == 'main' and c is not True: sys.exit('mainnet spend requires funding and a passing consensus verifier')
    if not good or c is False: sys.exit('not written: a check refused it')
    if a.fee < tx.vsize() and not a.low_fee: sys.exit(_low_fee(a.fee, tx.vsize()))
    return tx



def cmd_p2wsh_demo(a):
    pair = _pair(a)
    if a.pins and a.level not in map(str, p2wsh_pins.LEVELS): sys.exit(f'the earlier lock with pins has no level {a.level}')
    lock = _p2wsh_lock(a.level, test=not a.real, pins=a.pins)
    print(f'lock: {"the earlier lock with pins, " if a.pins else ""}level {a.level}, {lock.n} commitments, {_p2wsh_words(lock)}, '
          f'lengths {list(lock.D)}{"" if a.real else " (test limits)"}, {len(lock.script):,} bytes, {lock.ops()} operations')
    node = check.Node()
    try:
        print('node:', node.call('getnetworkinfo')['subversion'])
        addr = p2wsh_address('regtest', lock.script)
        fid = node.call('sendtoaddress', addr, 0.001)
        fund_hex = node.call('gettransaction', fid)['hex']
        fund = parse_tx(bytes.fromhex(fund_hex))
        vout = next(i for i, (v, spk) in enumerate(fund.outputs) if spk == b'\x00\x20' + hashlib.sha256(lock.script).digest())
        node.call('generatetoaddress', 1, node.addr)
        amount = fund.outputs[vout][0]
        if a.outputs < 1: sys.exit('--outputs: at least 1')
        fee = 2_000 + 43 * 2 * (a.outputs - 1)            # 2 sat/vB on the outputs past the first, at their longest
        share = (amount - fee) // a.outputs
        tos = [f'{node.call("getnewaddress")}:{share}' for _ in range(a.outputs - 1)] + [node.call('getnewaddress')]
        tx = p2wsh_build_spend(lock, 'regtest', f'{fid}:{vout}', amount, pay_outputs(tos, amount, fee, 'regtest'), fee,
                               'python' if a.python else a.solver, pair=pair)
        raw = tx.serialize().hex()
        print(f'  the spend leaves a forger {lock.left:,} arrangements of its openings; the bound for it 2^{math.log2(lock.forgery_bound(lock.left)):.2f}')
        good, why, peak = model.run(lock.script, tx.inputs[0].witness[:-1], tx, 0, amount, legacy=False)
        print(f'spend: {len(tx.inputs[0].witness)} witness items, {len(tx.outputs)} output(s), vsize {tx.vsize():,} '
              f'(at most {lock.spend_vsize([s for _, s in tx.outputs]):,}); model: {why}; '
              f'consensus library: {_yes(check.consensus(raw, fund_hex, vout))}')
        print('mempool under default relay rules:', check.verdict(node.call('testmempoolaccept', [raw])[0]))
        node.call('sendrawtransaction', raw); node.call('generatetoaddress', 1, node.addr)
        print('mined:', node.call('gettransaction', fid)['confirmations'] == 2 and
              node.call('getrawtransaction', tx.txid(), True, node.call('getbestblockhash'))['confirmations'] == 1)
        for k in range(len(tx.outputs)):                  # every output is signed: one satoshi less on any is refused
            bad = Tx(2, tx.locktime); bad.inputs.append(Input(fid, vout, tx.inputs[0].sequence, witness=tx.inputs[0].witness))
            bad.outputs = [(v - (i == k), spk) for i, (v, spk) in enumerate(tx.outputs)]
            print(f'the same witness paying one satoshi less on output {k}: model', model.run(lock.script, bad.inputs[0].witness[:-1],
                  bad, 0, amount, legacy=False)[1] + ';', 'consensus library', _yes(check.consensus(bad.serialize().hex(), fund_hex, vout)))
    finally:
        node.stop()


# ---------------------------------------------------------------- the legacy lock
def _lengths(D, n):
    if len(D) not in (1, n): sys.exit(f'--D takes one length or {n}')
    return tuple(D) if len(D) == n else (D[0],) * n


def _new_legacy(a):
    if a.level not in LEGACY_LEVELS: sys.exit(f'the levels are {", ".join(LEGACY_LEVELS)}')
    return legacy_four.Lock.level(int(a.level), _lengths(a.D, 4) if a.D else None)


def _load_legacy(d):
    if d.get('lock') != 'legacy-four': sys.exit('not a lock file of the legacy lock')
    return legacy_four.from_json(d)


def _to_json(lock, network):
    return legacy_four.to_json(lock, network)


def _describe(lock):
    f = lock.figures()
    return (f'D = {lock.D}, four components: scalar vectors of {", ".join(map(str, lock.Ns))}, a list of {lock.K} '
            f'entries opening {", ".join(map(str, lock.t))}, {len(lock.script):,} bytes, {lock.ops()} operations; '
            f'2^{f["log2_tries"]:.1f} signing trials, 2^{f["forgery"]:.1f} classical forgery work')


def cmd_legacy_new(a):
    if os.path.exists(a.file): sys.exit(f'{a.file} exists: one file a lock, and a lock is funded once')
    if a.network == 'main' and a.D and _lengths(a.D, 4) != legacy_four.LEVELS[int(a.level)][0]:
        sys.exit('custom Legacy lengths are for test networks only; use the standard lengths for this mainnet level')
    _require_mainnet_verifier(a.network)
    lock = _new_legacy(a)
    _write_secret(a.file, _to_json(lock, a.network))
    print(f'{a.file}: {_describe(lock)}')
    print('The output to fund is the whole script as a bare scriptPubKey. Nonstandard: it goes to a miner directly.')
    print('fundtx writes an unsigned funding transaction for signrawtransactionwithwallet.')


def parse_funding(raw, script, output=None):
    """(txid, output, sats) of the output of the funding transaction that the spend takes. A transaction that pays the
    lock more than once is refused unless --output names the one to spend: a lock is spent once, so the others stay
    locked for good."""
    t = parse_tx(raw)
    hits = [(i, v) for i, (v, spk) in enumerate(t.outputs) if spk == script]
    if not hits: raise SystemExit('no output of this transaction pays the lock')
    named = ', '.join(f'output {i} with {v:,} sats' for i, v in hits)
    if output is None:
        if len(hits) == 1: return t.txid(), hits[0][0], hits[0][1]
        most = max(hits, key=lambda h: (h[1], -h[0]))[0]
        sys.exit(f'the funding transaction pays this lock more than once: {named}. A lock is spent once, so one of them '
                 f'can be spent and the rest stay locked for good. To spend one and give up the rest, name it with '
                 f'--output N (the largest is output {most}); refusing to sign without it')
    pick = [h for h in hits if h[0] == output]
    if not pick: sys.exit(f'--output {output} is not an output of the funding transaction that pays this lock ({named})')
    rest = [h for h in hits if h[0] != output]
    if rest:
        print(f'spending output {output} only: ' + ', '.join(f'output {i} with {v:,} sats' for i, v in rest) +
              (' stays' if len(rest) == 1 else ' stay') + ' locked for good, since this lock is spent once', file=sys.stderr)
    return t.txid(), pick[0][0], pick[0][1]


def cmd_legacy_fundtx(a):
    d = json.load(open(a.file)); lock = _load_legacy(d)
    txid, n = a.input.split(':')
    if a.input_sats <= 0 or a.value <= 0 or a.fee < 0: sys.exit('--input-sats and --value are in sats, above 0, and --fee is not below 0')
    change = a.input_sats - a.value - a.fee
    if change < 0: sys.exit('the input does not cover the value and the fee')
    t = Tx(2, 0); t.inputs.append(Input(txid, int(n), 0xfffffffd))
    t.outputs.append((a.value, lock.script))
    if change >= 330: t.outputs.append((change, script_of_address(a.change, d['network'])))
    else: change = 0
    if not a.key:
        print(t.serialize().hex())
        print(f'unsigned: {a.value:,} sats to the lock, change {change:,}, fee {a.fee:,}; about {len(t.serialize()) + 110:,} '
              'bytes once signed. Sign with signrawtransactionwithwallet, or give --key.', file=sys.stderr)
        return
    k = json.load(open(a.key))                       # an ordinary P2WPKH key: {"network", "key", ...}, mode 600
    if k.get('network') != d['network']: sys.exit('the key is for another network than the lock')
    key = int(k['key'], 16); pub = ecc.compress(ecc.mul(key))
    spk = b'\x00\x14' + hash160(pub)
    if a.prev:                                       # the transaction that paid the key: its output and amount
        prev = parse_tx(bytes.fromhex(open(a.prev).read().strip()))
        if prev.txid() != txid: sys.exit('--prev is not the transaction of --input')
        if prev.outputs[int(n)] != (a.input_sats, spk): sys.exit('that output does not pay this key the amount of --input-sats')
    code = b'\x76\xa9\x14' + hash160(pub) + b'\x88\xac'
    r, s = ecc.sign(key, t.bip143_digest(0, code, a.input_sats))
    t.inputs[0].witness = [ecc.der(r, s), pub]
    raw = t.serialize().hex()
    c = check.consensus(raw, open(a.prev).read().strip(), int(n)) if a.prev else None
    print(raw)
    print(f'signed: {t.txid()}; {a.value:,} sats to the lock, change {change:,}, fee {a.fee:,}; {t.vsize():,} vB, '
          f'{a.fee / t.vsize():.2f} sat/vB; consensus library: {_yes(c) if a.prev else "not run (no --prev)"}. '
          'Nonstandard: give it to a miner directly.', file=sys.stderr)
    if c is False: sys.exit('refused by the consensus library')


def legacy_search_how(lock, how=None):
    """The solver's path for the lock with four components: `how`, or the solver built in solver/ unless Python is
    faster here (legacy_four_solver.default_legacy_solver); None for Python."""
    if how == 'python': return None
    return how or legacy_four_solver.default_legacy_solver()


def legacy_build_spend(lock, outpoint, outputs, log=print, how=None, pair=None):
    path = None if pair else legacy_search_how(lock, how)
    why = legacy_four_solver.outputs_fit(lock, outpoint, outputs) if pair or path else ''
    if why: raise SystemExit(f'{len(outputs)} output(s): {why}. Pay one address, or search with --python (slow at a real level)')
    if pair:
        seq, lt, sol, fig = hybrid.search_legacy(lock, outpoint, outputs, pair['gpu'], pair['cpu'], log=log,
                                                 cpu_share=pair['cpu_share'], cpu_threads=pair['cpu_threads'])
        s = fig['stage_seconds']
        log(f'  found by {_pair_names(pair)} in {fig["seconds"]:.1f} s ({s[0]:.1f} s nonce, {", ".join(f"{x:.1f}" for x in s[1:])} '
            f's subsets, by the clock here): {fig["nonce_tries"]:,} nonce tries, {", ".join(f"{x:,}" for x in fig["subset_tries"])} '
            f'subset tries counted, each part up to its hit or its end; {fig["nonces"]} nonce(s) used up; the CPU build took '
            f'{fig["cpu_share"]:.3f} of the ranks ({fig["share_from"]}); started '
            f'{", ".join(f"{n} {k} time(s)" for n, k in fig["starts"].items())}; scalars {sol["pick"]}')
        log(_not_counted(fig))
    elif path:
        seq, lt, sol, fig = legacy_four_solver.search(lock, outpoint, outputs, path, log=log)
        s = fig['solver_seconds']
        log(f'  found by {os.path.basename(path)} in {fig["seconds"]:.1f} s ({s[0]:.1f} s nonce, '
            f'{", ".join(f"{x:.1f}" for x in s[1:])} s subsets, in the solver): {fig["nonce_tries"]:,} nonce tries, '
            f'{", ".join(f"{x:,}" for x in fig["subset_tries"])} subset tries, each up to its hit; {fig["nonces"]} nonce(s) '
            f'that passed component 0; scalars {sol["pick"]}')
    else:
        seq, lt, sol, fig = legacy_four.search(lock, outpoint, outputs, log=log)
        log(f'  found in {fig["seconds"]:.1f} s on {os.cpu_count()} processes: {fig["nonce_tries"]:,} nonce tries, '
            f'{", ".join(f"{x:,}" for x in fig["subset_tries"])} subset tries (whole batches; the subset counts only those of '
            f'finished batches); {fig["nonces"]} nonce(s) that passed the first component; scalars {sol["pick"]}')
    tx = legacy.spend_tx(outpoint, seq, lt, outputs)
    tx.inputs[0].script_sig = lock.script_sig(tx, sol)
    tx.search_figures = fig
    return tx, sol


def _scriptsig_stack(tx):
    return [push_value(o, it) for o, it in parse(tx.inputs[0].script_sig)]


def cmd_legacy_spend(a):
    out, txid = _sign_once(a, _build_legacy_spend)
    print(f'{out}: spend {txid}. Nonstandard: give it to a miner directly.')


def _build_legacy_spend(a, d):
    _require_mainnet_verifier(d['network'])
    if a.fee <= 0: sys.exit('--fee is in sats, above 0')
    pair = _pair(a)
    lock = _load_legacy(d)
    fund_hex = open(a.funding).read().strip()
    output = a.output
    if a.outpoint:                                  # what was agreed to, by a tool that read the file before: checked here
        m = re.fullmatch(r'([0-9a-fA-F]{64}):(\d{1,6})', a.outpoint)
        if not m: sys.exit('--outpoint is TXID:OUTPUT: a txid of 64 hex characters, and the number of its output')
        if output is not None and output != int(m[2]): sys.exit('--output and --outpoint name different outputs')
        if parse_tx(bytes.fromhex(fund_hex)).txid() != m[1].lower():
            sys.exit('--funding is not the transaction of --outpoint: it changed since the spend was asked for, and nothing is signed')
        output = int(m[2])
    fid, vout, amt = parse_funding(bytes.fromhex(fund_hex), lock.script, output)
    outputs = pay_outputs(a.to, amt, a.fee, d['network'], own=(lock.script,))
    if any(v < 546 for v, _ in outputs): sys.exit('the fee leaves too little to pay out')
    print(f'funding {fid}:{vout}, {amt:,} sats; paying {", ".join(f"{v:,}" for v, _ in outputs)}, fee {a.fee:,}')
    tx, _ = legacy_build_spend(lock, (fid, vout), outputs, how='python' if a.python else a.solver, pair=pair)
    raw = tx.serialize().hex()
    good, why, peak = model.run(lock.script, _scriptsig_stack(tx), tx, 0)
    c = check.consensus(raw, fund_hex, vout)
    print(f'model: {why}, peak stack {peak}; consensus library: {_yes(c)}; {len(raw) // 2:,} bytes, '
          f'{a.fee / (len(raw) // 2):.2f} sat/vB')
    if d['network'] == 'main' and c is not True: sys.exit('mainnet spend requires funding and a passing consensus verifier')
    if not good or c is False: sys.exit('not written: a check refused it')
    return tx



def cmd_legacy_demo(a):
    pair = _pair(a)
    lock = _new_legacy(a)
    print(f'lock: {_describe(lock)}')
    node = check.Node()
    try:
        print('node:', node.call('getnetworkinfo')['subversion'])
        u = next(x for x in node.call('listunspent') if x['amount'] >= 1)
        value = 2_000_000
        f = Tx(2, 0); f.inputs.append(Input(u['txid'], u['vout'], 0xfffffffd))
        f.outputs = [(value, lock.script), (round(u['amount'] * 1e8) - value - 30_000, node.spk(node.addr))]
        signed = node.call('signrawtransactionwithwallet', f.serialize().hex()); assert signed['complete']
        fund_hex = signed['hex']
        print('funding, mempool under default relay rules:', check.verdict(node.call('testmempoolaccept', [fund_hex])[0]))
        node.call('generateblock', node.addr, [fund_hex])
        fid, vout, amt = parse_funding(bytes.fromhex(fund_hex), lock.script)
        outputs = [(amt - 20_000, node.spk(node.addr))]
        how = 'python' if a.python else a.solver
        path = legacy_search_how(lock, how)
        if pair: print(f'search: hybrid, {_pair_names(pair)}')
        else: print(f'search: {os.path.basename(path) if path else "Python on every core"}')
        tx, subs = legacy_build_spend(lock, (fid, vout), outputs, how=how, pair=pair)
        raw = tx.serialize().hex()
        good, why, peak = model.run(lock.script, _scriptsig_stack(tx), tx, 0)
        print(f'spend: {len(raw) // 2:,} bytes, {len(_scriptsig_stack(tx))} items; model: {why}, peak stack {peak}; '
              f'consensus library: {_yes(check.consensus(raw, fund_hex, vout))}')
        print('spend, mempool under default relay rules:', check.verdict(node.call('testmempoolaccept', [raw])[0]))
        for k in range(len(outputs)):                     # every output is signed: one satoshi less on any is refused
            bad = legacy.spend_tx((fid, vout), tx.inputs[0].sequence, tx.locktime, [(v - (i == k), spk) for i, (v, spk) in enumerate(outputs)])
            bad.inputs[0].script_sig = tx.inputs[0].script_sig
            print(f'the same scriptSig paying one satoshi less on output {k}: model', model.run(lock.script, _scriptsig_stack(bad), bad, 0)[1] + ';',
                  'consensus library', _yes(check.consensus(bad.serialize().hex(), fund_hex, vout)))
        blk = node.call('generateblock', node.addr, [raw])
        print('spend mined with generateblock:', node.call('getrawtransaction', tx.txid(), True, blk['hash'])['confirmations'] == 1)
        fig = tx.search_figures
        print(f'txid {tx.txid()}; sequence {tx.inputs[0].sequence}, locktime {tx.locktime}; search {fig["seconds"]:.1f} s, '
              f'{fig["nonce_tries"] + sum(fig["subset_tries"]):,} tries' + (' counted (hybrid: see above)' if pair else ''))
    finally:
        node.stop()


def _hybrid_rates(r, pair, what):
    """Prints the figures of hybrid.rate_p2wsh or hybrid.rates_legacy: for each search, each solver's rate alone, each
    one's rate while the other runs, and the sum of those two. Returns {search: (GPU build, CPU build)}, the rates of
    both at once."""
    g, c = pair['gpu'], pair['cpu']
    gn, cn = os.path.basename(g), os.path.basename(c)
    w, per = max(len(gn), len(cn)), hybrid._per_second
    print(f'{gn} and {cn} ({pair["cpu_threads"] or os.cpu_count()} threads): {what} on this machine [measured]')
    out = {}
    for name, row in r.items():
        a, b = row['alone'], row['both']
        ag, ac, bg, bc = per(a[g]), per(a[c]), per(b['gpu']), per(b['cpu'])
        print(f'  {name}')
        print(f'    each alone    {gn:<{w}} {ag:>14,.0f} tries a second ({a[g][0]:,} tries in {a[g][1]:.2f} s in the solver)')
        print(f'                  {cn:<{w}} {ac:>14,.0f} tries a second ({a[c][0]:,} tries in {a[c][1]:.2f} s in the solver)')
        print(f'    both at once  {gn:<{w}} {bg:>14,.0f} tries a second ({b["gpu"][0]:,} tries in {b["gpu"][1]:.2f} s in the solver, '
              f'one run; {bg / ag:.0%} of its rate alone)')
        if b['cpu']:
            print(f'                  {cn:<{w}} {bc:>14,.0f} tries a second ({b["cpu"][0]:,} tries in {b["cpu"][1]:.2f} s in the solver, '
                  f'{b["cpu_runs"]} run(s) inside that one, {b["covered"]:.0%} of its time; {bc / ac:.0%} of its rate alone)')
        else:
            print(f'                  {cn:<{w}} not measured: no run of it ended inside the run of {gn}; a longer run with --seconds')
        print(f'                  {"sum":<{w}} {bg + bc:>14,.0f} tries a second: {(bg + bc) / ag:.2f} times {gn} alone, '
              f'{(bg + bc) / max(ag, ac):.2f} times the faster of the two alone')
        if b['gpu_start'] is not None:
            print(f'                  {gn} took {b["gpu_start"]:.2f} s from its start to the start of its search')
        out[name] = (bg, bc)
    return out


def cmd_p2wsh_rate(a):
    """The solver's rate for SegWit PQSB's lock on this machine, at level 80's lengths, and the expected time to sign at
    every level; then the same for the earlier lock with pins, at that rate, for a vault made before. With --hybrid: of
    the GPU build and the CPU build, each alone and both at once (hybrid.rate_p2wsh)."""
    pair = _pair(a)
    if pair:
        both = _hybrid_rates(hybrid.rate_p2wsh(p2wsh_tags.TagLock.level(80), pair['gpu'], pair['cpu'], a.seconds or 4.0,
                                               pair['cpu_threads']), pair, 'the search of SegWit PQSB, on the lock of level 80,')
        rate = sum(both['p2wsh'])
        print(f'Expected time to sign on this machine with {_pair_names(pair)} [estimate: the expected tries at the sum of the '
              'two rates measured at once]')
        for b in sorted(p2wsh_tags.LEVELS):
            t = p2wsh_tags.TagLock.level(b).owner_tries()
            print(f'  level {b:<4} 2^{math.log2(t):.2f} tries: {estimates.when(t / rate)}')
        print('A vault of the earlier lock with pins, at the same rate [estimate]')
        for b in sorted(p2wsh_pins.LEVELS):
            t = p2wsh_pins.PinLock.level(b).owner_tries()
            print(f'  pins {b:<5} 2^{math.log2(t):.2f} tries: {estimates.when(t / rate)}')
        return
    path = a.solver or solver.segwit_solver(p2wsh_tags.TagLock.level(80), log=print, always=True)
    if not path or not os.path.exists(path): sys.exit('no solver: run solver/build.sh, or name one with --solver')
    n, sec = solver.rate(p2wsh_tags.TagLock.level(80), path, a.seconds or 4.0)
    print(f'{os.path.basename(path)}: the search of SegWit PQSB on this machine [measured, on the lock of level 80]')
    print(f'  {n / sec:>14,.0f} tries a second ({n:,} tries in {sec:.2f} s in the solver)')
    print(f'Expected time to sign on this machine with {os.path.basename(path)} [estimate: the expected tries at this rate]')
    for b in sorted(p2wsh_tags.LEVELS):
        t = p2wsh_tags.TagLock.level(b).owner_tries()
        print(f'  level {b:<4} 2^{math.log2(t):.2f} tries: {estimates.when(t / (n / sec))}')
    print('A vault of the earlier lock with pins, at the same rate [estimate]')
    for b in sorted(p2wsh_pins.LEVELS):
        t = p2wsh_pins.PinLock.level(b).owner_tries()
        print(f'  pins {b:<5} 2^{math.log2(t):.2f} tries: {estimates.when(t / (n / sec))}')


def cmd_legacy_rate(a):
    """The search's rates for the legacy lock on this machine, and the expected time to sign at every level: Python's on
    every core, or with --solver the solver's (legacy_four_solver.rates)."""
    pair = _pair(a)
    lock = legacy_four.Lock.level(124)
    if pair: return _legacy_rate_hybrid(lock, pair, a.quick, a.seconds)
    if a.solver: return _legacy_rate_solver(lock, a.solver, a.quick, a.seconds)
    r, W = legacy_four.rates(lock, seconds=a.seconds, tries=50_000 if a.quick else 200_000)
    print(f'Python search of the legacy lock with four components on this machine, {W} processes [measured]')
    for name, (one, allr) in r.items():
        print(f'  {name:<9} {one:>10,.0f} tries a second on one process, {allr:>12,.0f} on {W}')
    rate = [r['nonce'][1], r['subset 1'][1], r['subset 2'][1], r['subset 3'][1]]
    print(f'Expected time to sign on this machine with {W} processes [estimate: the expected tries at these rates]')
    for b in sorted(legacy_four.LEVELS):
        lk = legacy_four.Lock.level(b); q = lk.figures()['tries']
        sec = sum(x / y for x, y in zip(q, rate))
        print(f'  level {b:<4} 2^{math.log2(sum(q)):.2f} tries: {estimates.when(sec)}')


def _legacy_rate_solver(lock, path, quick=False, seconds=None):
    if not os.path.exists(path): sys.exit(f'no solver at {path}')
    r = legacy_four_solver.rates(lock, path, 'quick' if quick or seconds else None, seconds)
    print(f'{os.path.basename(path)}: the search of the legacy lock with four components on this machine [measured, on the lock of level 124]')
    rate = []
    for name in ('nonce', 'subset 1', 'subset 2', 'subset 3'):
        n, sec = r[name]
        rate.append(n / sec)
        print(f'  {name:<9} {n / sec:>14,.0f} tries a second ({n:,} tries in {sec:.2f} s in the solver)')
    print(f'Expected time to sign on this machine with {os.path.basename(path)} [estimate: the expected tries at these rates]')
    for b in sorted(legacy_four.LEVELS):
        q = legacy_four.Lock.level(b).figures()['tries']
        print(f'  level {b:<4} 2^{math.log2(sum(q)):.2f} tries: {estimates.when(sum(x / y for x, y in zip(q, rate)))}')


def _legacy_rate_hybrid(lock, pair, quick=False, seconds=None):
    """legacy rate --hybrid: the GPU build and the CPU build, each alone as legacy rate --solver measures it, and both
    at once (hybrid.rates_legacy); then the part of a subset component's ranks the CPU build would take, and the
    expected time to sign at every level."""
    r = hybrid.rates_legacy(lock, pair['gpu'], pair['cpu'], 'quick' if quick or seconds else None, seconds, pair['cpu_threads'])
    both = _hybrid_rates(r, pair, 'the search of the legacy lock with four components, on the lock of level 124,')
    names = ('nonce', 'subset 1', 'subset 2', 'subset 3')
    shares = [both[n][1] / sum(both[n]) for n in names[1:] if sum(both[n])]
    if shares:
        print('The part of a subset component\'s ranks for the CPU build at these rates (--cpu-share; a spend with --hybrid '
              f'measures it again, on component 1): {", ".join(f"{x:.3f}" for x in shares)} [measured]')
    rate = [sum(both[n]) for n in names]
    print(f'Expected time to sign on this machine with {_pair_names(pair)} [estimate: the expected tries at the sums of the '
          'rates measured at once; the solvers\' starts are not in it]')
    for b in sorted(legacy_four.LEVELS):
        q = legacy_four.Lock.level(b).figures()['tries']
        print(f'  level {b:<4} 2^{math.log2(sum(q)):.2f} tries: {estimates.when(sum(x / y for x, y in zip(q, rate)))}')


def _yes(v):
    return 'not built' if v is None else ('accepted' if v else 'REFUSED')


def _hybrid_flags(s, share=False):
    """--hybrid and the flags that go with it; --solver, which then names the GPU build, is the command's own."""
    s.add_argument('--hybrid', action='store_true', help='a GPU build and a CPU build of the solver at once, each on its own '
                                                         'part of the search (docs/hybrid.md); --solver then names the GPU build')
    s.add_argument('--cpu-solver', help='with --hybrid: the CPU build; by default search_armsha_cpu, search_shani_cpu or search_cpu in solver/')
    s.add_argument('--cpu-threads', type=int, help='with --hybrid: the threads of the CPU build; by default one a core')
    if share:
        s.add_argument('--cpu-share', type=float, help='with --hybrid: the part of each subset component\'s ranks the CPU build '
                                                       'takes, from 0 to 1; by default measured at the start, both solvers at once')


def main(argv=None):
    p = argparse.ArgumentParser(prog='python3 -m qsb2', description=__doc__.split('\n')[0],
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__.split('\n', 2)[2])
    sub = p.add_subparsers(dest='cmd', required=True)
    sub.add_parser('count'); sub.add_parser('check-mainnet')
    w = sub.add_parser('p2wsh').add_subparsers(dest='sub', required=True)
    s = w.add_parser('new'); s.add_argument('file'); s.add_argument('--network', default='main', choices=sorted(HRP))
    s.add_argument('--test-limits', action='store_true', help='every position at 59 bytes: for tests only')
    s.add_argument('--level', choices=P2WSH_LEVELS, default='80',
                   help='the forger\'s bound, in bits (see the README)')
    s = w.add_parser('spend'); s.add_argument('file'); s.add_argument('--outpoint', required=True)
    s.add_argument('--amount', type=int, required=True)
    s.add_argument('--to', action='append', required=True, metavar='ADDRESS[:SATS]',
                   help='an address to pay, with :SATS that many sats; without, all that is left after the others and the '
                        'fee. Give it once for each output: one of them, at most, without an amount')
    s.add_argument('--fee', type=int, required=True); s.add_argument('--solver'); s.add_argument('--python', action='store_true')
    s.add_argument('--funding', help='the funding transaction as hex, for a check by the consensus library')
    s.add_argument('--low-fee', action='store_true', help='write a spend that pays under 1 sat/vB, which many nodes do not relay')
    _hybrid_flags(s)
    s = w.add_parser('demo'); s.add_argument('--python', action='store_true')
    s.add_argument('--level', choices=P2WSH_LEVELS, default='80')
    s.add_argument('--real', action='store_true', help='the level\'s real lengths; without it every position at 59 bytes')
    s.add_argument('--pins', action='store_true', help='the earlier lock with pins at this level: no longer made, still spent')
    s.add_argument('--outputs', type=int, default=1, help='the spend pays this many addresses of the node, in equal parts')
    s.add_argument('--solver', help='the solver to search with; by default the one built in solver/')
    _hybrid_flags(s)
    s = w.add_parser('rate'); s.add_argument('--solver', help='the solver to measure; by default the one built in solver/')
    s.add_argument('--seconds', type=float, help='run for about this long in the solver; 4 by default')
    _hybrid_flags(s)
    l = sub.add_parser('legacy').add_subparsers(dest='sub', required=True)
    s = l.add_parser('new'); s.add_argument('file'); s.add_argument('--D', type=int, nargs='+')
    s.add_argument('--level', choices=LEGACY_LEVELS, default='124', help='the legacy lock with four components at this level (README)')
    s.add_argument('--network', default='main', choices=sorted(HRP))
    s = l.add_parser('fundtx'); s.add_argument('file'); s.add_argument('--input', required=True)
    s.add_argument('--input-sats', type=int, required=True); s.add_argument('--value', type=int, required=True)
    s.add_argument('--change', required=True); s.add_argument('--fee', type=int, required=True)
    s.add_argument('--key', help='sign the input here: a JSON file with the key of an ordinary P2WPKH output')
    s.add_argument('--prev', help='the transaction that paid the key, as hex: its output is checked, and the consensus library runs')
    s = l.add_parser('spend'); s.add_argument('file'); s.add_argument('--funding', required=True)
    s.add_argument('--to', action='append', required=True, metavar='ADDRESS[:SATS]',
                   help='as for p2wsh spend. The solver\'s builds take one output of at most 34 bytes of script; more '
                        'outputs only with --python')
    s.add_argument('--fee', type=int, required=True)
    s.add_argument('--output', type=int, help='for a funding transaction that pays the lock more than once: the output to '
                                              'spend. The others stay locked for good')
    s.add_argument('--outpoint', help='TXID:OUTPUT of the funding to spend: --funding must be that transaction, and that '
                                      'output is the one spent. For a tool that asked about it before the spend')
    s.add_argument('--solver', help='the solver to search with; by default the one built in solver/')
    s.add_argument('--python', action='store_true', help='search in Python on every core')
    _hybrid_flags(s, share=True)
    s = l.add_parser('rate'); s.add_argument('--solver', help='the solver\'s rates (legacy_four_solver.rates) instead of Python\'s')
    s.add_argument('--quick', action='store_true', help='fewer tries: a first look in seconds rather than minutes')
    s.add_argument('--seconds', type=float, help='run for about this long instead of a fixed number of tries')
    _hybrid_flags(s)
    s = l.add_parser('demo'); s.add_argument('--D', type=int, nargs='+', default=[58])
    s.add_argument('--level', default='124')
    s.add_argument('--solver', help='the solver to search with; by default the one built in solver/')
    s.add_argument('--python', action='store_true', help='search in Python on every core, not with the solver')
    _hybrid_flags(s, share=True)
    s = sub.add_parser('scan', help='the explorer\'s scanner (docs/explorer.md)'); scan.add_arguments(s)
    a = p.parse_args(argv)
    table = {('count', None): cmd_count, ('check-mainnet', None): cmd_check_mainnet,
             ('p2wsh', 'new'): cmd_p2wsh_new, ('p2wsh', 'spend'): cmd_p2wsh_spend, ('p2wsh', 'demo'): cmd_p2wsh_demo, ('p2wsh', 'rate'): cmd_p2wsh_rate,
             ('legacy', 'new'): cmd_legacy_new, ('legacy', 'fundtx'): cmd_legacy_fundtx, ('legacy', 'spend'): cmd_legacy_spend,
             ('legacy', 'demo'): cmd_legacy_demo, ('legacy', 'rate'): cmd_legacy_rate,
             ('scan', None): scan.cmd_scan}
    return table[(a.cmd, getattr(a, 'sub', None))](a)
