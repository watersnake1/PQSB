#!/usr/bin/env python3
"""tools/pqsb_app.py: a small local page that walks through a spend of PQSB on your own machine, in either mode:
Legacy PQSB (the legacy lock with four components) or SegWit PQSB (the P2WSH lock with tags over groups), at the level you choose, with the
expected time to sign at that level on the hardware you choose.

    python3 tools/pqsb_app.py                   opens the page (127.0.0.1 only) and prints its address
    python3 tools/pqsb_app.py --self-test       both modes through the page's own calls, on a throwaway regtest node
                                                (needs BITCOIN_BIN); --legacy-level and --segwit-level set the levels

The page runs the repository's own commands, unchanged:
    SegWit PQSB   p2wsh new      makes the lock: LOCK.json in the folder you choose, mode 600, and its P2WSH address,
                                 which any wallet can pay
                  p2wsh spend    the search and the spend, checked by the model and the consensus library; the spend
                                 is standard, so any node relays it
    Legacy PQSB   legacy new     makes the lock; a wallet cannot pay its 10 kB bare script, so the page gives an
                                 ordinary deposit address (P2WPKH, its key in DEPOSIT.key.json, mode 600) instead
                  legacy fundtx  the funding transaction from the payment to the deposit address; or, under Advanced,
                                 unsigned for your wallet, or signed with a key file of yours
                  legacy spend   the search and the spend; both transactions are nonstandard and go to a miner directly
    p2wsh rate, legacy rate      this machine's rates, for the time estimates
and, on regtest, a node of its own whose wallet of play coins pays the vault and mines its transactions.

A SegWit vault made before the lock with tags holds the earlier lock, with pins. It is listed as such and funded and
spent as before, with its own figures; no new vault gets that lock.

The time to sign is the expected tries of the level at the rates of the hardware: the machines measured in
qsb2/estimates.py, or this machine's own rates once measured. A single search varies widely around it.

The local backend checks vault files and returns only public vault data to the page. It listens on 127.0.0.1 only,
requires the printed session token for wallet requests, and answers only to that host name. It reaches the
network only when you ask it to: Fetch asks mempool.space for your payment's transaction by its txid, and the Explorer
tab downloads the explorer's index.json (docs/explorer.md), from PQSB_EXPLORER_INDEX. Everyone downloads the
same whole index, so its server does not learn which transaction you look at.
"""
import argparse
from contextlib import contextmanager
import atexit
import base64
import hashlib
import json
import math
import os
import pathlib
import re
import secrets
import stat
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from qsb2 import check, cli as wallet_cli, ecc, estimates, legacy_four, p2wsh, p2wsh_pins, p2wsh_tags, solver  # noqa: E402
from qsb2 import tx as txm  # noqa: E402
from qsb2.script import hash160  # noqa: E402

MODES = {'legacy': legacy_four, 'segwit': p2wsh_tags}
LOCKS = {'legacy': legacy_four.Lock, 'segwit': p2wsh_tags.TagLock}
LEVELS = {m: [str(b) for b in sorted(mod.LEVELS)] for m, mod in MODES.items()}
# SegWit PQSB's earlier lock, with pins: a vault made before the lock with tags holds it. It is told by its LOCK.json
# (p2wsh_tags.kind_of), keeps its own levels and figures, and is funded and spent as before. None is made any more.
EARLIER = p2wsh_pins
EARLIER_LEVELS = [str(b) for b in sorted(EARLIER.LEVELS)]
LOCK_WORDS = {'tags': 'the lock with tags', 'pins': 'the earlier lock, with pins', 'plain': 'the first lock, with no pins'}
DEFAULT_LEVEL = {'legacy': '124', 'segwit': '80'}            # the levels a new vault starts at
NETWORKS = ('main', 'regtest')
FILES = dict(lock='LOCK.json', kind='LOCK.kind.txt', address='LOCK.address.txt', deposit_key='DEPOSIT.key.json',
             deposit='DEPOSIT.address.txt', unsigned='FUND.unsigned.hex', funding='FUND.hex',
             outpoint='FUND.outpoint.txt', one_output='FUND.output.txt', prev='PREV.hex', spend='LOCK.spend.hex',
             mined='LOCK.spend.mined.txt',            # the spend's txid and block, once it is known to be mined
             change='CHANGE.txt',                     # the new vault that takes this vault's change: its folder, from here
             change_of='CHANGE.of.txt')               # in that vault: the vault whose change it takes, from there
FETCH = 'https://mempool.space/api/tx/{}/hex'
STATUS = 'https://mempool.space/api/tx/{}/status'
PUSH_PAGES = ('https://mempool.space/tx/push', 'https://blockstream.info/tx/push')   # pages that broadcast a raw transaction
# The explorer's index (python3 -m qsb2 scan, docs/explorer.md): a URL, or an index.json on this computer.
EXPLORER_INDEX = os.environ.get('PQSB_EXPLORER_INDEX', 'https://quantum.espressosys.com/index.json')
EXPLORER_PAGE = os.path.join(ROOT, 'explorer', 'index.html')
EXPLAINER_PAGE = os.path.join(ROOT, 'tools', 'explainer.html')   # the How it works tab: the toy lock, step by step
ANSWER_MAX = 8_000_002                       # characters: the hex of the largest transaction a block can hold, and a little
INDEX_MAX = 32 << 20                         # bytes: far above any real index, so a wrong address cannot fill memory

# Which machine of qsb2/estimates.py the solver built here stands for, if any.
BUILD_HARDWARE = {'search_metal': 'search_metal', 'search': 'rtx5090', 'search_armsha_cpu': 'search_armsha_cpu',
                  'search_shani_cpu': 'x86-cpu'}   # this machine's stand-in, by the build it has: a column, or estimates.SINGLE_BUILD

TOKEN = secrets.token_urlsafe(24)
# The Explorer tab's page shows an index downloaded from elsewhere, so it never gets TOKEN: it has a key of its own, which
# opens that page and nothing else, and it runs sandboxed in an origin of its own (EXPLORER_CSP), away from the API.
EXPLORER_KEY = secrets.token_urlsafe(16)
EXPLAINER_KEY = secrets.token_urlsafe(16)
APP_CSP = ("default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
           "frame-ancestors 'none'; form-action 'none'; base-uri 'none'")
EXPLAINER_CSP = ("sandbox allow-scripts; default-src 'none'; connect-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; font-src data:; "
                 "frame-ancestors 'self'; form-action 'none'; base-uri 'none'")
EXPLORER_CSP = ("sandbox allow-scripts allow-popups allow-popups-to-escape-sandbox; default-src 'none'; "
                "script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; "
                "frame-ancestors 'self'; form-action 'none'; base-uri 'none'")
STATE = dict(home=os.path.expanduser('~/pqsb'), folder=os.path.expanduser('~/pqsb/vault-01'), network='main', mode='segwit',
             level=DEFAULT_LEVEL['segwit'], hardware='auto', bitcoin_bin=os.environ.get('BITCOIN_BIN', ''), explorer=EXPLORER_INDEX)
SETTINGS = os.path.join(os.path.expanduser(os.environ.get('XDG_CONFIG_HOME') or '~/.config'), 'pqsb', 'settings.json')
MEASURE_SECONDS = 10                         # how long Measure this machine runs the search
MEASURED = {}                                # mode -> dict(rates=..., build=...), this machine's rates once measured
JOB = dict(kind=None, running=False, code=None, log=[], started=None, ended=None)
JOB_LOCK = threading.Lock()
VAULT_LOCK = threading.RLock()  # a request sees one selection, including its validation and file writes
_INDEX = dict(src=None, body=None, etag=None, modified=None, at=None)   # the last copy of the explorer's index
_INDEX_LOCK = threading.Lock()
_LOCKS, _FUND_VBYTES = {}, {}


def path(name, folder=None):
    return os.path.join(folder if folder is not None else STATE['folder'], FILES[name])


def read_text(name):
    try:
        with open(path(name), encoding='utf-8', errors='replace') as f: return f.read().strip()
    except OSError:
        return ''


def read_text_in(name, folder):
    try:
        with open(path(name, folder), encoding='utf-8', errors='replace') as f: return f.read().strip()
    except OSError:
        return ''


def write_file(name, text, mode=0o644, new=False, *, folder=None):
    target = path(name, folder)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | (os.O_EXCL if new else os.O_TRUNC)
    fd = os.open(target, flags, mode)
    with os.fdopen(fd, 'w') as f: f.write(text.strip() + '\n')


def lock_of(mode, level, earlier=False, plain=None):
    """A lock of this level with fresh secrets, for its figures only: they depend on the level, not on the secrets.
    earlier: SegWit PQSB's earlier lock, with pins, at its own level of that name. plain: (limits, entries) of the first
    SegWit lock, with no pins, which is of no level's table: a lock of that shape, whatever the level."""
    if plain and mode == 'segwit':
        if ('plain', plain) not in _LOCKS: _LOCKS[('plain', plain)] = p2wsh.Lock.generate(*plain)
        return _LOCKS[('plain', plain)]
    earlier = bool(earlier and mode == 'segwit')
    if (mode, level, earlier) not in _LOCKS:
        _LOCKS[(mode, level, earlier)] = EARLIER.PinLock.level(int(level)) if earlier else LOCKS[mode].level(int(level))
    return _LOCKS[(mode, level, earlier)]


def lock_kind(folder=None):
    """Which SegWit PQSB the vault in the folder holds, from its lock as it is now: 'tags', 'pins' or 'plain'; None for
    a Legacy vault, a folder with no vault yet, or a vault whose lock cannot be told."""
    got = vault_checked(folder)
    return got.get('lock_kind') if got else None


def earlier_open():
    """Whether the open vault holds an earlier SegWit lock: its figures are then the earlier lock's, at its level."""
    return STATE['mode'] == 'segwit' and lock_kind() in ('pins', 'plain') and STATE['level'] in EARLIER_LEVELS


def plain_open():
    """(limits, entries) of the open vault's lock when it is the first SegWit lock, with no pins; else None. That lock
    is of no table, so its size, tries and time are those of its own shape: with the figures of the lock with pins at
    the level of that name, a fee came out under what the spend needs, and the signer refused it."""
    if STATE['mode'] != 'segwit': return None
    got = vault_checked()
    return got.get('lock_shape') if got and got.get('lock_kind') == 'plain' else None


def funding_vbytes(level):
    """Legacy: the funding transaction's virtual size at this level, from the deposit coin with no change: one P2WPKH
    input (a 72-byte signature and a key) and one output paying the level's script."""
    if level not in _FUND_VBYTES:
        t = txm.Tx(2, 0); t.inputs.append(txm.Input('00' * 32, 0, 0xfffffffd, witness=[bytes(72), bytes(33)]))
        t.outputs.append((0, lock_of('legacy', level).script))
        _FUND_VBYTES[level] = t.vsize()
    return _FUND_VBYTES[level]


def payout_script(to):
    """The script the address `to` pays on the vault's network, or ValueError when it is not an address of it."""
    try: return txm.script_of_address(to, STATE['network'])
    except (ValueError, IndexError, OverflowError):
        net = 'mainnet' if STATE['network'] == 'main' else STATE['network']
        raise FieldError('to', f'That is not a {net} address. This vault is on {net}: enter a {net} address of yours.')


CHANGE_SPK = bytes([0, 32]) + bytes(32)     # the output to a change vault, for its size: P2WSH, 34 bytes of script


def spend_vbytes(mode, level, to=None, change=False):
    """The most virtual bytes the spend can take when it pays `to`, from the lock's own sizes: at most 1 vB (SegWit) or
    a few bytes (Legacy) above the spend itself, so a fee rate times this never falls under that rate. The size depends
    on the addresses paid: `to` is one or a list, one output each; without one yet, a P2WPKH address (22 bytes of
    script). A P2WSH or Taproot address is 12 more. change: one more output, to a new SegWit vault (P2WSH). SegWit: about
    1,180 vB with 8 positions and 1,065 with 9, to P2WPKH (the earlier lock, with pins: 1,061 with 9 positions, 1,077 or
    1,125 with 8; the first lock, with no pins: 1,130 with 10 positions over 90 entries), and 31 more for each P2WPKH
    output past the first, 43 for P2WSH or Taproot. Legacy: 1,748 to 1,754."""
    tos = [to] if isinstance(to, str) else list(to or [])
    spks = [payout_script(t) if t else bytes(22) for t in tos] or [bytes(22)]     # an address not given yet: P2WPKH
    if change: spks.append(CHANGE_SPK)
    lk = lock_of(mode, level, earlier_open(), plain_open())
    return lk.spend_vsize(spks) if mode == 'segwit' else lk.spend_size(spks)


# ---------------------------------------------------------------- the time to sign
def build_name():
    return solver.build_name(solver.default_solver() or '')


def hardware_choices():
    """[(key, label)]: this machine first, then every machine measured in qsb2/estimates.py."""
    mode = STATE['mode']
    here = f'This machine, measured ({MEASURED[mode]["build"]})' if mode in MEASURED else 'This machine, not measured yet'
    return [('auto', here)] + [(k, f'{h["name"]}, {h["build"]}') for k, h in estimates.HARDWARE.items()]


def rates_of(key, mode):
    """(rates, where they come from) for a hardware choice, or (None, why) when there are none yet."""
    if key == 'auto':
        if mode in MEASURED: return MEASURED[mode]['rates'], f'measured here with {MEASURED[mode]["build"]}'
        hw = BUILD_HARDWARE.get(build_name())
        if not hw: return None, 'no rates for this machine yet: measure them below'
        h = estimates.HARDWARE.get(hw) or estimates.SINGLE_BUILD[hw]
        return h['p2wsh' if mode == 'segwit' else 'legacy'], f'not measured yet, so the rates of {h["name"]}, {h["build"]}, stand in'
    h = estimates.HARDWARE[key]
    return h['p2wsh' if mode == 'segwit' else 'legacy'], f'measured on {h["name"]}, {h["build"]}'


def estimates_table(mode):
    """Every level of the mode: its forger's bound, the signer's expected tries, and the time on each hardware. For an
    open vault of the earlier SegWit lock, that lock's levels and figures; for one of the first lock, with no pins, the
    one row of that lock, under the level its record names."""
    cols = [(k, lbl) for k, lbl in hardware_choices()]
    rows = []
    earlier = mode == STATE['mode'] and earlier_open()
    plain = plain_open() if mode == STATE['mode'] else None
    for b in ([STATE['level']] if plain else EARLIER_LEVELS if earlier else LEVELS[mode]):
        lk = lock_of(mode, b, earlier, plain)
        tries = lk.owner_tries() if mode == 'segwit' else sum(lk.figures()['tries'])
        cells = {}
        for k, _ in cols:
            r, _src = rates_of(k, mode)
            cells[k] = None if r is None else estimates.seconds(mode, lk, r)
        rows.append(dict(level=b, log2_tries=round(math.log2(tries), 2), seconds=cells,
                         when={k: (estimates.when(s) if s is not None else '') for k, s in cells.items()}))
    short = lambda k: 'This machine' if k == 'auto' else estimates.HARDWARE[k]['name']    # the select carries the build
    return dict(columns=[dict(key=k, label=short(k)) for k, _ in cols], rows=rows)


def estimate_now():
    r, src = rates_of(STATE['hardware'], STATE['mode'])
    if r is None: return dict(text=src, seconds=None)
    s = estimates.seconds(STATE['mode'], lock_of(STATE['mode'], STATE['level'], earlier_open(), plain_open()), r)
    return dict(seconds=s, when=estimates.when(s), source=src,
                text=f'About {estimates.when(s)} expected at level {STATE["level"]}, {src}.')


RATE_LINE = re.compile(r'^\s+(nonce|subset [123])\s+([\d,]+) tries a second(?: on one process,\s+([\d,]+) on \d+)?')
P2WSH_RATE_LINE = re.compile(r'^\s+([\d,]+) tries a second \(')
P2WSH_BUILD_LINE = re.compile(r'^(\S+): the search of SegWit PQSB')     # the build p2wsh rate measured: the faster of two


def measured_build(out, default):
    """The build `p2wsh rate` says it measured (solver.segwit_solver takes the faster of a GPU and a CPU build), else `default`."""
    return next((m.group(1) for m in map(P2WSH_BUILD_LINE.match, out) if m), default)


def measure_args(mode):
    """The command that measures this machine for the mode, for about MEASURE_SECONDS."""
    s = solver.default_solver()
    if mode == 'segwit':
        if not s: raise ValueError('SegWit PQSB needs the solver: run solver/build.sh')
        return ['p2wsh', 'rate', '--seconds', MEASURE_SECONDS]
    return ['legacy', 'rate', '--seconds', MEASURE_SECONDS] + (['--solver', s] if s else [])


def api_measure(b):
    """This machine's rates for the current mode: the search the spend will use (the solver built in solver/, or Python
    for Legacy PQSB when no solver is built) run for about MEASURE_SECONDS. The estimates then use these rates, and the
    hardware is set to this machine."""
    mode = STATE['mode']
    args, s = measure_args(mode), solver.default_solver()
    build = os.path.basename(s) if s else 'Python on every core'

    def done(code, out):
        if code != 0: return
        if mode == 'segwit':
            got = [float(m.group(1).replace(',', '')) for m in map(P2WSH_RATE_LINE.match, out) if m]
            if got: MEASURED[mode] = dict(rates=got[0], build=measured_build(out, build))
        else:
            got = {m.group(1): float((m.group(3) or m.group(2)).replace(',', '')) for m in map(RATE_LINE.match, out) if m}
            if len(got) == 4: MEASURED[mode] = dict(rates=[got[k] for k in ('nonce', 'subset 1', 'subset 2', 'subset 3')], build=build)
        if mode in MEASURED and STATE['mode'] == mode: STATE['hardware'] = 'auto'
    return run_job('measure', args, done=done)


# ---------------------------------------------------------------- the commands, one at a time
NOISE = re.compile(r'that does not pass in Python: skipped|^fundtx writes an unsigned funding transaction|'
                   r'^The output to fund is the whole script as a bare scriptPubKey')   # lines of the tools that say nothing here


def short(line):
    """A line of output for the screen: a long run of hex cut to its start, everything else whole."""
    return re.sub(r'[0-9a-fA-F]{200,}', lambda m: f'{m.group()[:64]}... ({len(m.group()):,} hex characters)', line)


def run_job(kind, args, env_extra=None, done=None, then=None):
    """Runs python3 -m qsb2 ARGS in the repository, and keeps what it prints. done(code, stdout) runs at the end. then:
    for a step of two commands, then(code, stdout), once the first ended well, gives (args, done, then) of the next,
    or None to stop there; the step is one job, so nothing else runs between them."""
    with JOB_LOCK:
        if JOB['running']: return 'another step is still running'
        JOB.update(kind=kind, running=True, code=None, log=[], started=time.time(), ended=None)
    env = dict(os.environ, **(env_extra or {}))

    def one(args):
        out = []
        JOB['log'].append('$ ' + ' '.join(['python3 -m qsb2'] + [str(a) for a in args]))
        p = subprocess.Popen([sys.executable, '-u', '-m', 'qsb2'] + [str(a) for a in args], cwd=ROOT, env=env,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

        def pump(stream, keep):
            for line in stream:
                line = line.rstrip('\n')
                if keep: out.append(line)
                if not NOISE.search(line): JOB['log'].append(short(line))
        t = threading.Thread(target=pump, args=(p.stderr, False)); t.start()
        pump(p.stdout, True); t.join()
        return p.wait(), out

    def work():
        nonlocal args, done, then
        try:
            while True:
                code, out = one(args)
                if done: done(code, out)
                nxt = then(code, out) if then and code == 0 else None
                if not nxt: break
                args, done, then = nxt
        except Exception as e:                       # noqa: BLE001
            JOB['log'].append(f'error: {e}'); code = -1
        with JOB_LOCK:
            JOB.update(running=False, code=code, ended=time.time())
    threading.Thread(target=work, daemon=True).start()
    return None


# ---------------------------------------------------------------- what the page asks for
HEX = re.compile(r'^[0-9a-fA-F]+$')
TXID = re.compile(r'^[0-9a-fA-F]{64}$')
COIN = re.compile(r'^[0-9a-fA-F]{64}:\d{1,6}$')
ADDRESS = re.compile(r'^[A-Za-z0-9]{14,90}$')


class FieldError(ValueError):
    """What to fix in one field: the page shows it at that field, the command line prints it and asks again."""
    def __init__(self, field, text):
        super().__init__(text); self.field = field


class Confirm(ValueError):
    """Something to ask before going on: the page asks it, and sends the request again with `key` set to `value` once
    agreed. A value other than True names what was asked about, so that the answer cannot be taken for another."""
    def __init__(self, key, text, value=True):
        super().__init__(text); self.key = key; self.value = value


HIGH_RATE = 150                              # sat/vB: a fee rate above this is asked about before it is used


def fee_slip(fee, rate_, sats):
    """Whether a fee looks like a slip of the keyboard: a rate over HIGH_RATE sat/vB, or a fee over half the coin."""
    return rate_ > HIGH_RATE or 2 * fee > sats


def fee_asked(b, fee, rate_, sats, what):
    if fee_slip(fee, rate_, sats) and b.get('high_fee_ok') is not True:
        raise Confirm('high_fee_ok', f'The fee for {what} would be {fee:,} sats ({rate_:g} sat/vB), out of {sats:,} sats. A fee is '
                                     'usually a few sat/vB, and it cannot be taken back. Use this fee?')


def amount(v, name, field='sats'):
    if not str(v).isdigit() or int(v) <= 0: raise FieldError(field, f'Enter the {name} in sats, a whole number above 0.')
    return int(v)


def rate(v, name, field='fee_rate'):
    try: r = float(v)
    except (TypeError, ValueError): r = 0
    if not 0 < r <= 10_000: raise FieldError(field, f'Enter the {name} rate in sat/vB, a number above 0.')
    return r


def pay_to(v):
    """The address to pay, as typed: an address by its looks, of the vault's network (payout_script)."""
    to = str(v or '').strip()
    if not to: raise FieldError('to', 'Enter the address to pay: an address of yours.')
    if not ADDRESS.match(to): raise FieldError('to', 'That is not an address. Enter the address to pay: an address of yours.')
    payout_script(to)
    return to


class VaultProblem(ValueError):
    """The vault's own files do not hold together: shown on the page, and no step runs in that folder."""


PROBLEM = ('This vault\'s {} {}, so nothing can be done with it, and it must not be paid: its coins could not be spent. '
           'Restore the file from your backup, or open another vault.')
NO_RECORD = ('This folder holds a vault\'s files ({}), but its record {} is missing or cannot be read, so nothing can be '
             'done with it, and it must not be paid. Restore the folder from your backup, or open another vault.')
LOCK_SEEN = {}                                   # a lock's path: (its file's time and size, its network, what is wrong)
KIND_KEPT = set()                                # older records that could not be rewritten: not tried at every look


def folder_kind():
    """(mode, level) of the vault in the folder, or None."""
    try: k = kind_at(STATE['folder'])
    except VaultProblem: return None
    return (k[0], k[1]) if k else None


def lock_network(folder):
    with open(os.path.join(folder, FILES['lock'])) as f:
        lock = json.load(f)
    if not isinstance(lock, dict) or lock.get('network') not in NETWORKS:
        raise ValueError('the lock has an unknown network')
    return lock['network']


def lock_seen(folder):
    """(network, '') of the lock in the folder, or (None, what is wrong with its file). The secrets file is opened once
    for each state of it, told by its time and size, and not at every look."""
    lock = os.path.join(folder, FILES['lock'])
    try: st = os.stat(lock)
    except FileNotFoundError: return None, 'is missing'
    except OSError: return None, 'cannot be opened'
    key = (st.st_mtime_ns, st.st_size)
    seen = LOCK_SEEN.get(lock)
    if seen and seen[0] == key: return seen[1], seen[2]
    try: network, why = lock_network(folder), ''
    except OSError: return None, 'cannot be opened'                 # in use at this instant, perhaps: looked at again
    except ValueError: network, why = None, 'cannot be read, or names no network'
    LOCK_SEEN[lock] = (key, network, why)
    return network, why


def _keep_network(kind, k, network):
    """Writes the network into an older record, in place and with its time kept: the vaults are ordered by it."""
    if kind in KIND_KEPT: return
    tmp = None
    try:
        st = os.stat(kind)
        if not os.access(kind, os.W_OK): raise PermissionError(13, 'read-only', kind)
        fd, tmp = tempfile.mkstemp(prefix='.pqsb-', dir=os.path.dirname(kind))
        with os.fdopen(fd, 'w') as f: f.write(f'{k[0]} {k[1]} {network}\n')
        os.utime(tmp, ns=(st.st_atime_ns, st.st_mtime_ns))
        os.replace(tmp, kind); tmp = None
        os.chmod(kind, stat.S_IMODE(st.st_mode))
    except OSError:
        KIND_KEPT.add(kind)                         # a record that cannot be written: left as it is, and not tried again
    finally:
        if tmp:
            try: os.unlink(tmp)
            except OSError: pass


def kind_at(folder):
    """(mode, level, network) of the vault in the folder, or None. A record of an older version names no network: it is
    read from the lock once and written into the record, so that the secrets file is not opened again for it."""
    kind = os.path.join(folder, FILES['kind'])
    try:
        with open(kind, encoding='utf-8', errors='replace') as f: k = f.read().split()
    except OSError:
        return None
    if len(k) < 2 or k[0] not in MODES or (len(k) > 2 and k[2] not in NETWORKS): return None
    if k[1] not in LEVELS[k[0]] and not (k[0] == 'segwit' and k[1] in EARLIER_LEVELS): return None
    if len(k) > 2: return k[0], k[1], k[2]
    network, why = lock_seen(folder)
    if why: raise VaultProblem(PROBLEM.format(FILES['lock'], why))
    _keep_network(kind, k, network)
    return k[0], k[1], network


VAULT_SEEN = {}                                  # a vault's folder: (what its files look like from outside, the check)
VAULT_NOW = {}                                   # a vault's folder: (a digest of its files' contents, the check)
CHECKED = ('lock', 'address', 'funding', 'outpoint', 'unsigned', 'spend', 'mined')      # the files the check reads
NO_CHECK = dict(fault=None, spk=None, address='', coin=None, spent_by='', spend_hex='', lock_kind=None, lock_shape=None)
BUSY = 'cannot be opened just now'


def _text(data):
    return (data or b'').decode('utf-8', 'replace').strip()


def _tx(data):
    """The transaction of a file of hex; None for a file that is not there or is empty. ValueError for any other."""
    raw = _text(data)
    if not raw: return None
    try: return txm.parse_tx(bytes.fromhex(raw))
    except Exception: raise ValueError('not a transaction') from None             # noqa: BLE001


def _levels(mode, lock):
    """The levels whose lock this is, in the table of its own kind (SegWit: the lock with tags, or the earlier lock with
    pins), or None for a lock that is of no table: the first SegWit lock, with no pins."""
    table = MODES[mode].LEVELS
    try:
        if mode != 'segwit': shape = (tuple(lock.D), tuple(lock.t), lock.K, tuple(lock.Ns))
        elif p2wsh_tags.kind_of(lock) == 'tags': shape = (tuple(lock.D), len(lock.coms), lock.sched, lock.sizes, lock.cutoff)
        else: shape, table = (tuple(lock.D), len(lock.coms), lock.k), EARLIER.LEVELS
    except AttributeError:
        return None
    return [str(bits) for bits, v in table.items() if tuple(v) == shape]


def _vault_check(k, f):
    """What the files of a vault say together, from their contents (f: name to bytes, None for a file not there):
    fault, (the file, what is wrong with it) or None; spk, the scriptPubKey the vault's coin is paid to; address, the
    SegWit vault's address; coin, (txid, output, sats) of the funding the spend takes; spent_by, the txid of the vault's
    spend when it has one, and spend_hex, that spend when only the lock holds it. The lock is loaded as the signer loads
    it, and every other file must be about that lock: the level of the record, the saved address, the funding and its
    outpoint, the unsigned funding, the spend and its mined mark. The address is the lock's own, never the saved line."""
    mode, level, network = k
    out = dict(NO_CHECK)

    def bad(name, text):
        out.update(fault=(name, text), address='', coin=None); return out
    if f['lock'] is None: return bad('lock', 'is missing')
    try: d = json.loads(f['lock'])
    except ValueError: return bad('lock', 'cannot be read, or names no network')
    if not isinstance(d, dict) or d.get('network') not in NETWORKS: return bad('lock', 'cannot be read, or names no network')
    if d['network'] != network: return bad('lock', 'is for another network than the vault\'s record says')
    try:
        if mode == 'legacy' and d.get('lock') != 'legacy-four': raise ValueError('not a Legacy lock')
        lock = MODES[mode].from_json(d)
        script = lock.script
    except Exception:                                                              # noqa: BLE001
        return bad('lock', f'does not hold the secrets of a {mode} PQSB lock')
    if mode == 'segwit':
        out.update(lock_kind=p2wsh_tags.kind_of(lock))
        if out['lock_kind'] == 'plain': out.update(lock_shape=(tuple(lock.D), lock.n))      # of no table: its own figures
    levels = _levels(mode, lock)
    if levels is not None and level not in levels:
        return bad('kind', f'says {level} bits, and the lock in the folder is ' + (f'one of {levels[0]} bits' if levels else 'of no level of this version'))
    if mode == 'segwit':
        own = txm.p2wsh_address(network, script)
        if _text(f['address']) not in ('', own):
            return bad('lock', 'is not the lock of this vault\'s address: its secrets cannot spend what that address holds')
        spk = txm.script_of_address(own, network)
        out.update(spk=spk, address=own)
    else:
        spk = script
        out.update(spk=spk)
    try: fund = _tx(f['funding'])
    except ValueError: return bad('funding', 'is not a transaction')
    pays = [(i, v) for i, (v, to) in enumerate(fund.outputs) if to == spk] if fund else []
    if fund and not pays: return bad('lock', 'is not the lock that this vault\'s funding transaction pays: its secrets cannot spend it')
    if mode == 'segwit':
        if _text(f['outpoint']):
            m = re.fullmatch(r'([0-9a-f]{64}):(\d{1,6}) (\d{1,16})', _text(f['outpoint']))
            if m and not fund:
                bad('funding', 'is missing')
                out['fault'] += (f'This vault\'s {FILES["funding"]} is missing: {FILES["outpoint"]} says the vault was funded by '
                                 f'transaction {m[1]}. Nothing can be done with the vault until that file is back, and it must not '
                                 f'be paid again. Save that transaction, as hex, as {FILES["funding"]} in the vault\'s folder (a block '
                                 'explorer shows a transaction\'s hex), or restore the file from your backup.',)
                return out
            if not m or fund.txid() != m[1] or (int(m[2]), int(m[3])) not in pays:
                return bad('outpoint', f'does not name an output of {FILES["funding"]} that pays this vault')
            out.update(coin=(m[1], int(m[2]), int(m[3])))
    else:
        if pays: out.update(coin=(fund.txid(),) + max(pays, key=lambda o: (o[1], -o[0])))
        try: unsigned = _tx(f['unsigned'])
        except ValueError: return bad('unsigned', 'is not a transaction')
        if unsigned and not any(to == spk for _, to in unsigned.outputs): return bad('unsigned', 'does not pay this vault\'s lock')
    recorded = d.get('spent_by') if isinstance(d.get('spent_by'), str) else ''
    try: spend = _tx(f['spend'])
    except ValueError: return bad('spend', 'is not a transaction')
    if spend:
        if recorded and spend.txid() != recorded: return bad('spend', 'is not the spend that this vault\'s lock recorded')
        took = (spend.inputs[0].txid, spend.inputs[0].vout) if spend.inputs else None
        if fund and (not took or took[0] != fund.txid() or took[1] not in [i for i, _ in pays]):
            return bad('spend', 'does not spend this vault\'s funding')
        if fund and mode == 'legacy': out.update(coin=(fund.txid(), took[1], dict(pays)[took[1]]))
        out.update(spent_by=spend.txid())
    elif recorded:                                  # spent, by its lock's own record: the spend's file is not needed to know
        kept = d.get('spend_hex') if isinstance(d.get('spend_hex'), str) else ''
        try: kept = kept if txm.parse_tx(bytes.fromhex(kept)).txid() == recorded else ''
        except Exception: kept = ''                                                 # noqa: BLE001
        out.update(spent_by=recorded, spend_hex=kept)
    mark = _text(f['mined']).split()
    if mark and mark[0] != out['spent_by']: return bad('mined', 'is not about this vault\'s spend')
    return out


LOOK = threading.local()                         # within one_look: the checks made in it, by folder and record


@contextmanager
def one_look():
    """Within it, a vault's files are read once: every part of one status answer then speaks of the same files."""
    LOOK.seen = {}
    try: yield
    finally: LOOK.seen = None


def vault_now(folder, k):
    """_vault_check on the vault's files as they are at this instant. They are read whole at every call (once within
    one_look), so that a file put in place of another is seen whatever its time and size; the check itself is made once
    for each content."""
    held = getattr(LOOK, 'seen', None)
    if held is not None:
        if (folder, k) not in held: held[(folder, k)] = _vault_now(folder, k)
        return held[(folder, k)]
    return _vault_now(folder, k)


def _vault_now(folder, k):
    f = {}
    try:
        for name in CHECKED:
            try:
                with open(path(name, folder), 'rb') as stream: f[name] = stream.read()
            except FileNotFoundError: f[name] = None
    except OSError:                                 # held by another program: nothing is shown, and it is looked at again
        return dict(NO_CHECK, fault=(name, BUSY))
    h = hashlib.sha256(repr(k).encode())
    for name in CHECKED: h.update(b'-' if f[name] is None else b'+' + len(f[name]).to_bytes(8, 'big') + f[name])
    seen = VAULT_NOW.get(folder)
    if not seen or seen[0] != h.digest(): seen = VAULT_NOW[folder] = (h.digest(), _vault_check(k, f))
    return seen[1]


def _stamp(name, folder):
    try: st = os.stat(path(name, folder))
    except OSError: return None
    return st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def vault_seen(folder, k):
    """vault_now for the list of vaults, which shows no address: made again only when a file of the vault looks changed
    from outside, so that the secrets of every vault are not read at every look. The open vault is always read."""
    key = (k,) + tuple(_stamp(n, folder) for n in CHECKED)
    seen = VAULT_SEEN.get(folder)
    if seen and seen[0] == key: return seen[1]
    got = vault_now(folder, k)
    if not (got['fault'] and got['fault'][1] == BUSY): VAULT_SEEN[folder] = (key, got)
    return got


def problem_of(got):
    """The fault of a check in words for the page: its own sentence when it has one, which says how to mend it."""
    fault = got['fault']
    return '' if not fault else fault[2] if len(fault) > 2 else PROBLEM.format(FILES[fault[0]], fault[1])


def vault_checked(folder=None):
    """The check of the vault in the folder as it is now, or None for a folder with no vault that can be told."""
    folder = folder or STATE['folder']
    try: k = kind_at(folder)
    except VaultProblem: return None
    return vault_now(folder, k) if k else None


def vault_problem(folder=None):
    """What keeps the vault in the folder from being used, in words for the page, or '': a file of it is missing, cannot
    be read, or is not about the lock in the folder; or the folder holds a vault's files without a record that can be
    read. Told from the files as they are now."""
    folder = folder or STATE['folder']
    try: k = kind_at(folder)
    except VaultProblem as e: return str(e)
    if not k:
        held = vault_files(folder)
        if not held or (JOB['running'] and JOB['kind'] == 'new' and folder == STATE['folder']): return ''   # being made
        return NO_RECORD.format(', '.join(held), FILES['kind'])
    return problem_of(vault_now(folder, k))


def vault_address(folder=None):
    """The SegWit vault's address to pay, from its lock as it is now: never a saved line that the lock at hand was not
    checked against, and '' for a vault with a problem or with its spend, which takes no payment."""
    if vault_problem(folder): return ''
    got = vault_checked(folder)
    return got['address'] if got and not got['fault'] and not got['spent_by'] else ''


def vault_spend(folder=None):
    """The vault's spend, as hex, or '': its file, or, when only the lock holds it, the lock's own copy, which the check
    took only if it is the transaction of the txid the lock recorded. The page shows this, and its actions use it."""
    raw = read_text_in('spend', folder or STATE['folder'])
    if raw: return raw
    got = vault_checked(folder)
    return got['spend_hex'] if got and not got['fault'] else ''


def lock_spent(folder=None):
    """Whether the vault's lock has its spend: by the lock's own record, with or without the spend's file."""
    got = vault_checked(folder)
    return bool(got and got['spent_by'])


def pays_vault(raw, folder):
    """Whether the transaction raw pays the lock that is in the folder now: asked before a step's result is kept."""
    got = vault_checked(folder)
    if not got or got['fault'] or vault_problem(folder): return False
    try: return any(to == got['spk'] for _, to in txm.parse_tx(bytes.fromhex(raw)).outputs)
    except Exception: return False                                                 # noqa: BLE001


def sound_vault():
    problem = vault_problem()
    if problem: raise VaultProblem(problem)


def vault_files(folder=None):
    """The names of a vault's own files that are in the folder."""
    return [FILES[k] for k in FILES if os.path.lexists(path(k, folder))]


def _listed(name, d):
    """A vault of the list, or None for a folder that holds none."""
    problem, spk, k = '', None, None
    try: k = kind_at(d)
    except VaultProblem as e:                       # an older record whose lock does not say the network
        with open(os.path.join(d, FILES['kind']), encoding='utf-8', errors='replace') as f: k = tuple(f.read().split()[:2]) + (None,)
        problem = str(e)
    if not k:                                       # a vault's files without a record that can be read: said, not hidden
        held = [] if d == STATE['folder'] and JOB['running'] and JOB['kind'] == 'new' else vault_files(d)
        if not held: return None
        return dict(name=name, path=d, mode=None, level=None, network=None, sats=None, status='damaged',
                    problem=NO_RECORD.format(', '.join(held), FILES['kind']), mtime=os.path.getmtime(d))
    got = None
    if not problem:                                 # the open vault is read as it is now; the others when they look changed
        got = vault_now(d, k) if d == STATE['folder'] else vault_seen(d, k)
        problem = problem_of(got)
    has = lambda n: os.path.exists(os.path.join(d, FILES[n]))                          # noqa: E731
    sound = got and not problem
    return dict(name=name, path=d, mode=k[0], level=k[1], network=k[2], problem=problem,
                lock=got.get('lock_kind') if got else None,                         # SegWit: tags, pins or plain
                sats=got['coin'][2] if sound and got['coin'] else None,          # of the funding the lock here can spend
                status='damaged' if problem else 'spent' if has('mined') else 'spend built' if got['spent_by'] else 'funded' if has('funding') else 'secrets set up',
                change_from=_named(_beside(d, read_text_in('change_of', d))),             # the vault whose change it took
                waiting=bool(not problem and has('change_of') and change_of(d)),         # for that change: pays nothing else
                mtime=os.path.getmtime(os.path.join(d, FILES['kind'])))


def _named(folder):
    """A vault's folder as the page names it: from the vaults folder, or whole when it is elsewhere; None for none."""
    if not folder: return None
    rel = os.path.relpath(folder, STATE['home'])
    return rel if not rel.startswith('..') else folder


def vaults():
    """Every vault in the vaults folder (and the folder itself, as the page once kept one there): its name, mode, level,
    network, where it stands, and the sats it holds when the funding says. A vault whose files do not hold together is
    listed as damaged, and one that cannot be looked at does not keep the others from the list."""
    home, out = STATE['home'], []
    try: names = sorted(n for n in os.listdir(home) if os.path.isdir(os.path.join(home, n)))
    except OSError: names = []
    for name, d in [('.', home)] + [(n, os.path.join(home, n)) for n in names]:
        try: v = _listed(name, d)
        except Exception as e:                                                        # noqa: BLE001
            v = dict(name=name, path=d, mode=None, level=None, network=None, sats=None, status='damaged', mtime=0,
                     problem=f'This vault\'s files cannot be read ({type(e).__name__}), so nothing can be done with it, and it '
                             'must not be paid. Restore the folder from your backup, or open another vault.')
        if v: out.append(v)
    return out


def next_vault(home=None):
    """The folder of a new vault: vault-01, vault-02, ... in the vaults folder, the first not taken."""
    home = home or STATE['home']
    n = 1
    while os.path.exists(os.path.join(home, f'vault-{n:02d}')): n += 1
    return os.path.join(home, f'vault-{n:02d}')


def api_vault(b):
    """Opens a vault of the list, with its mode, level and network; or, with new, a new vault's folder (made when its
    secrets are set up)."""
    if JOB['running']: raise ValueError('a step is still running: wait for it before changing vaults')
    if b.get('new'):
        STATE['folder'] = next_vault(); return {'folder': STATE['folder']}
    v = next((x for x in vaults() if x['name'] == str(b.get('name'))), None)
    if not v: raise ValueError('no such vault in the vaults folder')
    STATE['folder'] = v['path']                     # a damaged vault opens too, to say what is wrong with it
    if v['mode'] in MODES and v['level'] in LEVELS[v['mode']] + (EARLIER_LEVELS if v['mode'] == 'segwit' else []):
        STATE.update(mode=v['mode'], level=v['level'])
    if v['network'] in NETWORKS: STATE['network'] = v['network']
    return {'folder': v['path']}


def saved():
    """What the tool keeps between runs, in SETTINGS: the Bitcoin Core folder of the regtest node."""
    if not SETTINGS: return {}
    try:
        with open(SETTINGS) as f: d = json.load(f)
    except (OSError, ValueError): return {}
    return d if isinstance(d, dict) else {}


def remember(**kw):
    """Keeps these for the next run. A file that cannot be written is no error: the next run asks again."""
    d = saved()
    if not SETTINGS or all(d.get(k) == v for k, v in kw.items()): return
    d.update(kw)
    try:
        os.makedirs(os.path.dirname(SETTINGS), exist_ok=True)
        with open(SETTINGS + '.tmp', 'w') as f: json.dump(d, f, indent=1)
        os.replace(SETTINGS + '.tmp', SETTINGS)
    except OSError: pass


def open_latest():
    """At start: the latest vault not yet spent, or a new vault."""
    open_ = [v for v in vaults() if v['status'] not in ('spent', 'damaged') and not v.get('waiting')]
    if open_:
        v = max(open_, key=lambda x: x['mtime'])
        STATE.update(folder=v['path'], mode=v['mode'], level=v['level'], network=v['network'])
    else:
        STATE['folder'] = next_vault()


def api_settings(b):
    home = os.path.abspath(os.path.expanduser(str(b.get('home') or STATE['home'])))
    default_folder = next_vault(home) if home != STATE['home'] else STATE['folder']
    folder = os.path.abspath(os.path.expanduser(str(b.get('folder') or default_folder)))
    mode = b.get('mode', STATE['mode'])
    if mode not in MODES: raise ValueError('mode: legacy or segwit')
    if b.get('network') not in NETWORKS: raise ValueError('network: main or regtest')
    level = str(b.get('level'))
    k = None
    try: k = kind_at(folder)
    except VaultProblem: pass
    if level not in LEVELS[mode] and not (k and k[:2] == (mode, level)):          # an earlier vault keeps its own level
        raise ValueError(f'level: one of {", ".join(LEVELS[mode])}')
    hw = str(b.get('hardware') or 'auto')
    hw = estimates.RENAMED.get(hw, hw)
    if hw != 'auto' and hw not in estimates.HARDWARE: raise ValueError('hardware: one of the list')
    bitcoin_bin = os.path.expanduser(str(b.get('bitcoin_bin', STATE['bitcoin_bin']) or '').strip())
    if JOB['running']:
        requested = (home, folder, mode, level, b['network'], hw, bitcoin_bin)
        if requested != tuple(STATE[k] for k in ('home', 'folder', 'mode', 'level', 'network', 'hardware', 'bitcoin_bin')):
            raise ValueError('wait for the running step before changing settings')
        return
    problem = vault_problem(folder)
    if problem: raise VaultProblem(problem)
    k = kind_at(folder)
    if k and k != (mode, level, b['network']):
        raise ValueError(f'this vault is {k[0]} PQSB at level {k[1]} on {k[2]}: its settings are fixed once its secrets are '
                         'set up. Start a new vault to change them.')
    STATE.update(home=home, folder=folder, network=b['network'], mode=mode, level=level, hardware=hw,
                 bitcoin_bin=bitcoin_bin)
    if 'bitcoin_bin' in b: remember(bitcoin_bin=STATE['bitcoin_bin'])


def need_verifier():
    if STATE['network'] == 'main': check.require_verifier()


def api_new(b):
    if os.path.exists(path('lock')): raise ValueError('this vault has its secrets already: start a new vault for another payment')
    held = vault_files()
    if held:                                        # new secrets beside an earlier vault's address or funding: never
        raise ValueError(f'this folder holds files of a vault ({", ".join(held)}) without its {FILES["lock"]}: new secrets '
                         'are not made beside them. Restore the file from your backup, or start a new vault.')
    need_verifier()
    os.makedirs(STATE['folder'], exist_ok=True)
    folder, network = STATE['folder'], STATE['network']
    mode, level = STATE['mode'], STATE['level']

    def done(code, out):
        if code != 0: return
        write_file('kind', f'{mode} {level} {network}', folder=folder)
        if mode == 'segwit':                                    # p2wsh new prints the address to fund
            addr = next((l.split(':', 1)[1].strip() for l in out if l.startswith('fund once:')), '')
            if ADDRESS.match(addr): write_file('address', addr, folder=folder)
    if mode == 'segwit':
        return run_job('new', ['p2wsh', 'new', path('lock'), '--level', level, '--network', network], done=done)
    return run_job('new', ['legacy', 'new', path('lock'), '--level', level, '--network', network], done=done)


def api_deposit(b):
    """Legacy: the deposit address of this folder's lock, made once, with its key in DEPOSIT.key.json (mode 600)."""
    if STATE['mode'] != 'legacy': raise ValueError('SegWit PQSB has no deposit address: pay the vault\'s own address')
    if not os.path.exists(path('lock')): raise ValueError('set up the secrets first')
    not_spent()
    if lock_network(STATE['folder']) != STATE['network']:
        raise ValueError('the lock belongs to a different network')
    try:
        with wallet_cli._signing_lock(os.path.realpath(path('lock'))):
            return {'address': _deposit_address()}
    except SystemExit as exc:
        raise ValueError('the vault is in use; retry the deposit step') from exc


def _saved_deposit_address():
    """Derive the address from the on-disk key before enabling a payment to it."""
    with open(path('deposit_key')) as f: record = json.load(f)
    network = STATE['network']
    try:
        key = int(record['key'], 16)
        if record['network'] != network or not 1 <= key < ecc.N: raise ValueError
    except (ValueError, KeyError, TypeError):
        raise ValueError('invalid deposit key or network; check the vault backup') from None
    addr = txm.segwit_address(network, 0, hash160(ecc.compress(ecc.mul(key))))
    if record.get('address', addr) != addr:
        raise ValueError('the saved deposit key and address disagree; check the vault backup')
    return addr


def published_deposit():
    addr = read_text('deposit')
    if addr and STATE['mode'] == 'legacy':
        try:
            if _saved_deposit_address() == addr: return addr
        except (OSError, ValueError):
            pass  # The deposit action reports the error or repairs an interrupted publication.
    return ''


def _deposit_address():
    """Under the vault reservation, commit the key before publishing its recoverable address."""
    key_file, address_file = path('deposit_key'), path('deposit')
    network = STATE['network']
    if os.path.lexists(key_file):
        addr = _saved_deposit_address()
        if os.path.lexists(address_file):
            with open(address_file) as f: published = f.read().strip()
            if published == addr: return addr
            if not addr.startswith(published):
                raise ValueError('the published deposit address disagrees with the key; check the vault backup')
        # A key written by an older version might not have been synced before interruption.
        with open(key_file, 'r+b') as f: os.fsync(f.fileno())
    else:
        if os.path.lexists(address_file):
            raise ValueError('the deposit address exists but its key is missing; restore the original key')
        key = 1 + secrets.randbelow(ecc.N - 1)
        addr = txm.segwit_address(network, 0, hash160(ecc.compress(ecc.mul(key))))
        record = dict(network=network, key=f'{key:064x}', address=addr)
        wallet_cli._atomic_private_write(key_file, json.dumps(record) + '\n')
    wallet_cli._atomic_private_write(address_file, addr + '\n')
    return addr


def _parse(raw, txid=None):
    if not raw: raise FieldError('hex', 'Paste the raw transaction, as hex.')
    if not HEX.match(raw) or len(raw) % 2: raise FieldError('hex', 'That is not hex. Paste the raw transaction, as hex.')
    try: t = txm.parse_tx(bytes.fromhex(raw))
    except Exception: raise FieldError('hex', 'That hex is not a transaction.')    # noqa: BLE001
    if txid and t.txid() != txid.lower(): raise FieldError('hex', 'That transaction is not the one of this txid.')
    return t


def one_output(txid, outs, what, agreed, chosen=None):
    """Of the outputs (vout, sats) of the transaction txid that pay the vault, the one to spend. A vault is spent once,
    so of several one is spent, the largest unless chosen names it, and the others stay locked for good: asked first.
    The answer is kept with the transaction's txid and the output, in FUND.output.txt, so that it is asked once for a
    transaction and asked again for another, or for a funding file put in the folder by hand."""
    if len(outs) == 1: return outs[0]
    pick = max(outs, key=lambda o: (o[1], -o[0])) if chosen is None else next(o for o in outs if o[0] == chosen)
    asked = f'{txid}:{pick[0]}'                     # what the question is about, and what its answer must name
    if read_text('one_output') == asked: return pick
    if agreed != asked:
        rest = sum(v for _, v in outs) - pick[1]
        raise Confirm('one_output_ok',
                      f'This transaction pays {what} {"twice" if len(outs) == 2 else f"{len(outs)} times"}: ' +
                      ', '.join(f'output {i} with {v:,} sats' for i, v in outs) +
                      f'.\n\nA vault can be spent once only. The builder can spend output {pick[0]}' +
                      (', the largest,' if pick == max(outs, key=lambda o: (o[1], -o[0])) else '') + f' and the other '
                      f'{rest:,} sats stay locked for good: neither this builder nor the command line will spend them, since a '
                      'second spend would show more of the vault\'s secrets.\n\nThis cannot be undone. Go on with '
                      f'output {pick[0]} and give up the other {rest:,} sats?', asked)
    write_file('one_output', asked)
    return pick


def _paying(t, addr, what, agreed=None, chosen=None):
    """(vout, sats) of the output of t that pays addr. agreed is for the vault's own address: the answer to one_output's
    question, or False for none yet; None refuses several outputs outright."""
    spk = txm.script_of_address(addr, STATE['network'])
    outs = [(i, v) for i, (v, s) in enumerate(t.outputs) if s == spk]
    if not outs: raise FieldError('hex', f'This transaction pays nothing to {what}. Is it the right payment?')
    if len(outs) > 1 and agreed is None:
        raise FieldError('hex', f'This transaction pays {what} more than once: a vault takes one payment.')
    if chosen is not None and chosen not in [i for i, _ in outs]: raise ValueError(f'output {chosen} of this transaction does not pay {what}')
    return one_output(t.txid(), outs, what, agreed, chosen)


def not_spent():
    """A vault takes no payment and no step once it has its spend: by its spend's file, or by its lock's own record."""
    if read_text('spend') or lock_spent(): raise ValueError('this vault\'s spend is built already: start a new vault for another payment')


def legacy_lock_out(raw, agreed=None):
    """(txid, vout) of the output of the funding transaction raw that pays this folder's Legacy lock: of several, the
    largest. agreed None reads which it is, for the list and the node; a step that keeps or spends it gives the answer
    to one_output's question, or False for none yet."""
    t = _parse(raw)
    with open(path('lock')) as f: script = legacy_four.from_json(json.load(f)).script
    outs = [(i, v) for i, (v, s) in enumerate(t.outputs) if s == script]
    if not outs: raise ValueError('this transaction pays nothing to the vault\'s lock')
    if agreed is None: return t.txid(), max(outs, key=lambda o: (o[1], -o[0]))[0]
    return t.txid(), one_output(t.txid(), outs, 'the vault\'s lock', agreed)[0]


def api_fetch(b):
    """The payment's transaction from mempool.space, by its txid: the one call to the network, and only on request."""
    txid = str(b.get('txid', '')).strip().lower()
    if not txid: raise FieldError('txid', 'Enter your payment\'s txid: your wallet shows it once the payment is sent.')
    if not TXID.match(txid): raise FieldError('txid', 'That is not a txid: a txid is 64 hex characters.')
    if STATE['network'] != 'main': raise ValueError('Fetch reads mainnet only: paste the transaction instead')
    req = urllib.request.Request(FETCH.format(txid), headers={'User-Agent': 'pqsb-app'})
    try:
        with urllib.request.urlopen(req, timeout=20) as f: raw = f.read(ANSWER_MAX + 1).decode().strip()
        if len(raw) > ANSWER_MAX: raise ValueError('the answer is too long to be a transaction')
    except urllib.error.HTTPError as e:
        if e.code == 404: raise FieldError('txid', 'mempool.space does not know this txid. Check it, wait a moment if the '
                                                   'payment was just sent, or paste the raw transaction instead.')
        raise ValueError(f'mempool.space did not answer with it: {e}')
    except Exception as e:                                                          # noqa: BLE001
        raise ValueError(f'mempool.space did not answer with it: {e}')
    _parse(raw, txid)
    return {'hex': raw}


def tx_status(txid):
    """Mainnet: whether a transaction is mined, asked of mempool.space by its txid, and only on request. state is mined
    (with the block's height), mempool (seen, not mined), unseen (not known there: a nonstandard transaction shows only
    once it is mined) or unknown (no answer, with why)."""
    def ask(url):
        with urllib.request.urlopen(urllib.request.Request(url.format(txid), headers={'User-Agent': 'pqsb-app'}), timeout=20) as f:
            return f.read(ANSWER_MAX)
    try:
        d = json.loads(ask(STATUS))
        if not isinstance(d, dict) or type(d.get('confirmed')) is not bool:
            raise ValueError('invalid confirmation status')
        if d['confirmed']:
            height = d.get('block_height')
            if type(height) is not int or height < 0: raise ValueError('invalid confirmation height')
            return dict(txid=txid, state='mined', height=height)
        try: ask(FETCH)                         # its status reads unconfirmed for a transaction it has never seen, too
        except urllib.error.HTTPError as e:
            if e.code == 404: return dict(txid=txid, state='unseen')
            raise
        return dict(txid=txid, state='mempool')
    except urllib.error.HTTPError as e:
        if e.code == 404: return dict(txid=txid, state='unseen')
        return dict(txid=txid, state='unknown', why=f'mempool.space answered HTTP {e.code}')
    except Exception as e:                                                          # noqa: BLE001
        return dict(txid=txid, state='unknown', why=f'mempool.space did not answer: {e}')


FUNDING_MINED = set()                        # (folder, txid) pairs from the latest successful funding checks


def api_funding_status(b):
    """Mainnet: whether the vault's funding is mined (tx_status)."""
    if STATE['network'] != 'main': raise ValueError('the check reads mainnet only')
    raw = read_text('funding')
    if not raw: raise ValueError('this vault has no funding yet')
    txid = _parse(raw).txid()
    key = (STATE['folder'], txid)
    got = tx_status(txid)
    if got['state'] == 'mined': FUNDING_MINED.add(key)
    else: FUNDING_MINED.discard(key)
    return got


STATUS_LOCK = threading.Lock()


def api_spend_status(b):
    """Mainnet: whether the vault's spend is mined (tx_status). Once it is, the vault keeps that: it is spent."""
    with VAULT_LOCK:
        check_selection(b)
        sound_vault()
        if STATE['network'] != 'main': raise ValueError('the check reads mainnet only')
        folder = STATE['folder']
        raw = vault_spend()
        if not raw: raise ValueError('this vault has no spend yet')
        txid = _parse(raw).txid()
    # Do not hold up vault switching while the status service answers.
    with STATUS_LOCK:
        r = tx_status(txid)
        with VAULT_LOCK:
            if vault_problem(folder) or vault_spend(folder) != raw: return r     # damaged or changed meanwhile
            if r['state'] == 'mined':
                write_file('mined', f'{txid} {r["height"]}', folder=folder)
            elif r['state'] in ('mempool', 'unseen'):
                try: os.unlink(path('mined', folder))
                except FileNotFoundError: pass
    return r


def node_confirmations(t):
    """The confirmations of transaction t on the regtest node, read from any of its outputs that is still unspent, or
    None: a spend can pay several addresses, and the first may be spent already."""
    for i in range(len(t.outputs)):
        coin = NODE.call('gettxout', t.txid(), i, False)
        if coin: return coin['confirmations']
    return None


def spend_mined():
    """dict(txid, height) once the vault's spend is known to be mined, else None. Known from the file the regtest node's
    mining or the mainnet check wrote; without it, the regtest node is asked for the spend's coin, and the file written."""
    got = read_text('mined').split()
    if got: return dict(txid=got[0], height=int(got[1]) if len(got) > 1 and got[1].isdigit() else None)
    raw = vault_spend()
    if not (raw and NODE and STATE['network'] == 'regtest'): return None
    try:
        t = txm.parse_tx(bytes.fromhex(raw)); txid = t.txid()
        conf = node_confirmations(t)
        if conf is None: return None
        height = NODE.call('getblockcount') - conf + 1
    except Exception:                                                              # noqa: BLE001
        return None
    write_file('mined', f'{txid} {height}')
    return dict(txid=txid, height=height)


def awaits_change():
    """A vault made to take another vault's change takes no other payment: refused, with that vault named."""
    parent = change_of()
    if parent: raise ValueError(f'this vault takes the change of {os.path.relpath(parent, STATE["home"])}\'s spend, and no other '
                                'payment: do not pay it. Its funding is that spend, once built')


def api_lock_paid(b):
    """SegWit: the payment to the lock's own address is the funding. Keeps it, and its output and amount for the spend."""
    if STATE['mode'] != 'segwit': raise ValueError('Legacy PQSB is funded through its deposit address')
    not_spent(); awaits_change()
    addr = vault_address()
    if not addr: raise ValueError('set up the secrets first')
    raw = str(b.get('hex', '')).strip()
    t = _parse(raw, str(b.get('txid', '')).strip().lower() or None)
    vout, sats = _paying(t, addr, 'the vault\'s address', b.get('one_output_ok') or False)
    write_file('funding', raw); write_file('outpoint', f'{t.txid()}:{vout} {sats}')
    return {'outpoint': f'{t.txid()}:{vout}', 'sats': sats}


def api_deposit_paid(b):
    """Legacy: the funding transaction from the payment to the deposit address: all of it to the lock, less the fee,
    signed with the deposit key by legacy fundtx, which checks the coin against the payment and runs the consensus
    library."""
    if not os.path.exists(path('deposit_key')): raise ValueError('make the deposit address first')
    not_spent()
    if read_text('funding'):     # a second funding of the same payment conflicts with the first, which a miner may hold
        raise ValueError('this vault has its funding transaction already: submit that one (step 2)')
    raw = str(b.get('hex', '')).strip()
    t = _parse(raw, str(b.get('txid', '')).strip().lower() or None)
    fr = rate(b.get('fee_rate'), 'fee')
    fee = math.ceil(fr * funding_vbytes(STATE['level']))
    vout, sats = _paying(t, read_text('deposit'), 'the deposit address')
    value = sats - fee
    if value < 10_000: raise ValueError(f'The payment of {sats:,} sats leaves {value:,} after a fee of {fee:,}: too little to put in the vault, which must hold at least 10,000 sats.')
    fee_asked(b, fee, fr, sats, 'the funding transaction')
    write_file('prev', raw)
    args = ['legacy', 'fundtx', path('lock'), '--input', f'{t.txid()}:{vout}', '--input-sats', sats, '--value', value,
            '--change', read_text('deposit'), '--fee', fee, '--key', path('deposit_key'), '--prev', path('prev')]

    folder = STATE['folder']

    def done(code, out):
        line = out[0].strip() if out else ''
        if code == 0 and HEX.match(line) and not pays_vault(line, folder):
            JOB['log'].append('not kept: the vault\'s files changed while the step ran, and this does not pay its lock'); return
        if code == 0 and HEX.match(line):
            write_file('funding', line, folder=folder); JOB['log'].append(f'wrote {path("funding", folder)}')
    return run_job('fundtx', args, done=done)


def api_fundtx(b):
    """Legacy, advanced: the funding transaction from any coin, unsigned for your wallet, or signed with a key file."""
    if STATE['mode'] != 'legacy': raise ValueError('SegWit PQSB: pay the vault\'s address from your wallet')
    if not os.path.exists(path('lock')): raise ValueError('set up the secrets first')
    not_spent()
    if read_text('funding'): raise ValueError('this vault has its funding transaction already')
    coin = str(b.get('coin', '')).strip()
    if not COIN.match(coin): raise FieldError('coin', 'Enter the coin that pays for the funding, as TXID:OUTPUT.')
    sats, value, fee = (amount(b.get('coin_sats'), 'coin\'s amount', 'coin_sats'), amount(b.get('value'), 'amount for the vault', 'value'),
                        amount(b.get('fee'), 'fee', 'fee'))
    change = str(b.get('change', '')).strip()
    if not ADDRESS.match(change): raise FieldError('change', 'Enter a change address: an address of yours.')
    if value + fee > sats: raise FieldError('value', 'The coin does not cover the amount and the fee.')
    args = ['legacy', 'fundtx', path('lock'), '--input', coin, '--input-sats', sats, '--value', value, '--change', change,
            '--fee', fee]
    key = os.path.expanduser(str(b.get('key_path') or '').strip())
    if key:
        if not os.path.isfile(key): raise FieldError('key_path', 'There is no file at this path.')
        prev = str(b.get('prev_hex', '')).strip()
        if not HEX.match(prev) or len(prev) % 2: raise FieldError('prev_hex', 'Paste the transaction that paid the coin, as hex: it is needed with a key file.')
        write_file('prev', prev)
        args += ['--key', key, '--prev', path('prev')]

    folder = STATE['folder']

    def done(code, out):
        raw = out[0].strip() if out else ''
        if code == 0 and HEX.match(raw) and not pays_vault(raw, folder):
            JOB['log'].append('not kept: the vault\'s files changed while the step ran, and this does not pay its lock'); return
        if code == 0 and HEX.match(raw):
            write_file('funding' if key else 'unsigned', raw, folder=folder)
            JOB['log'].append(f'wrote {path("funding" if key else "unsigned", folder)}')
    return run_job('fundtx', args, done=done)


def api_funding(b):
    """Legacy: the funding transaction signed in your wallet. It must pay the vault's lock."""
    if STATE['mode'] != 'legacy': raise ValueError('SegWit PQSB: pay the vault\'s address from your wallet')
    if not os.path.exists(path('lock')): raise ValueError('set up the secrets first')
    not_spent()
    raw = str(b.get('hex', '')).strip()
    if not HEX.match(raw) or len(raw) % 2: raise FieldError('hex', 'Paste the signed funding transaction, as hex.')
    try: legacy_lock_out(raw, b.get('one_output_ok') or False)
    except Confirm: raise
    except ValueError as e: raise FieldError('hex', str(e)[0].upper() + str(e)[1:] + '.')
    write_file('funding', raw)


RELAY_FLOOR = 'The fee must be at least 1 sat/vB for SegWit PQSB. Many nodes relay nothing below that, and a vault is spent once.'


# ---------------------------------------------------------------- several addresses, and change to a new vault
# A spend takes the vault's whole coin. It can pay several addresses, each an amount, and one of them the rest; or send
# the rest to a new vault, as change. The change never goes back to the vault itself: a second spend of its secrets
# would show more of them. The new vault is made before the search, since its address is one of the outputs, and the
# spend, once built, is its funding: it can be spent once that spend is mined, with a spend of its own (about 1,180 vB).
MAX_OUTPUTS = 20                             # addresses one spend pays: far above need, each 31 to 43 vB
LEGACY_ONE = ('Legacy PQSB pays one address. In a legacy signature the outputs come after the nonce the solver searches, '
              'and its builds have room for one output only: a Legacy spend can neither pay several addresses nor send '
              'change. To split a payment, use SegWit PQSB.')


def change_level(level):
    """The level of a change vault: the vault's own, or for an earlier lock of no level of the lock with tags, the
    nearest above it."""
    tags = [int(x) for x in LEVELS['segwit']]
    return str(next((x for x in tags if x >= int(level)), tags[-1]))


def _beside(folder, rel):
    return os.path.normpath(os.path.join(folder, rel)) if rel else None


def change_of(folder=None):
    """The folder of the vault whose change this vault waits for, or None. A vault waits from when it is made for the
    change until its funding is known: while that vault has no spend, or has one that pays this vault. Such a vault
    takes no other payment, since a vault takes one."""
    folder = folder or STATE['folder']
    parent = _beside(folder, read_text_in('change_of', folder))
    if not parent or read_text_in('funding', folder) or not os.path.exists(path('lock', parent)): return None
    raw = vault_spend(parent)
    if not raw: return parent
    got = vault_checked(folder)
    try: return parent if got and got['spk'] and any(s == got['spk'] for _, s in txm.parse_tx(bytes.fromhex(raw)).outputs) else None
    except Exception: return None                                                  # noqa: BLE001


def change_vault(parent):
    """The change vault already made for the vault in parent and still free to take its change, or None: a sound SegWit
    vault of the same network that names parent back, not funded and not spent."""
    child = _beside(parent, read_text_in('change', parent))
    if not child: return None
    try: k = kind_at(child)
    except VaultProblem: return None
    if not k or k[0] != 'segwit' or k[2] != lock_network(parent) or vault_problem(child): return None
    if change_of(child) != os.path.normpath(parent) or lock_spent(child): return None
    return child


def keep_change_vault(parent, child, level, network, out):
    """The records of a change vault that p2wsh new has just made in child (out: what it printed): its own, as for any
    vault, the vault whose change it takes, and in parent the vault that takes parent's change. True once it is sound
    and named by parent, which the spend then pays."""
    write_file('kind', f'segwit {level} {network}', folder=child)
    addr = next((l.split(':', 1)[1].strip() for l in out if l.startswith('fund once:')), '')
    if ADDRESS.match(addr): write_file('address', addr, folder=child)
    write_file('change_of', os.path.relpath(parent, child), folder=child)
    write_file('change', os.path.relpath(child, parent), folder=parent)
    return change_vault(parent) == child and bool(vault_address(child))


def settle_change(parent):
    """Once the vault in parent has its spend, and the spend pays its change vault once: the spend is that vault's
    funding, kept there as FUND.hex with its output in FUND.outpoint.txt, as a payment to it would be. Written once."""
    child = _beside(parent, read_text_in('change', parent))
    raw = vault_spend(parent)
    if not child or not raw or read_text_in('funding', child) or change_of(child) != os.path.normpath(parent): return
    got = vault_checked(child)
    if not got or got['fault'] or not got['spk']: return
    t = txm.parse_tx(bytes.fromhex(raw))
    outs = [(i, v) for i, (v, s) in enumerate(t.outputs) if s == got['spk']]
    if len(outs) != 1: return
    write_file('funding', raw, folder=child); write_file('outpoint', f'{t.txid()}:{outs[0][0]} {outs[0][1]}', folder=child)


def change_info(folder=None):
    """For the page: the change vault of this vault, dict(name, sats, funded), once its spend pays it; else None."""
    folder = folder or STATE['folder']
    child, raw = _beside(folder, read_text_in('change', folder)), vault_spend(folder)
    if not child or not raw: return None
    got = vault_checked(child)
    if not got or got['fault'] or not got['spk']: return None
    sats = next((v for v, s in txm.parse_tx(bytes.fromhex(raw)).outputs if s == got['spk']), None)
    if sats is None: return None
    return dict(name=os.path.relpath(child, STATE['home']), sats=sats, funded=bool(read_text_in('funding', child)))


def recipients(b):
    """The addresses the spend asked for pays, [(address, sats or None for the rest)], and whether the rest goes to a
    new vault as change: from b['outputs'], rows of {to, sats}, and b['change']; or from b['to'], one address that takes
    it all. FieldError names the field to fix: to_N or sats_N of row N (to, for b['to'])."""
    change = b.get('change') is True
    rows, name = b.get('outputs'), (lambda k, i: f'{k}_{i}')
    if rows is None: rows, name = [dict(to=b.get('to'))], (lambda k, i: k)
    if not isinstance(rows, list) or not rows: raise FieldError(name('to', 0), 'Enter the address to pay: an address of yours.')
    if len(rows) > MAX_OUTPUTS: raise ValueError(f'a spend pays at most {MAX_OUTPUTS} addresses')
    if STATE['mode'] == 'legacy' and (len(rows) > 1 or change): raise ValueError(LEGACY_ONE)
    got = vault_checked()
    own = {got['spk']} if got and got['spk'] else set()
    kept = change_vault(STATE['folder'])
    if kept and vault_checked(kept): own.add(vault_checked(kept)['spk'])
    out, seen = [], {}
    for i, r in enumerate(rows):
        if not isinstance(r, dict): raise ValueError('each address to pay is a row of an address and an amount')
        try: to = pay_to(r.get('to'))
        except FieldError as e: raise FieldError(name('to', i), str(e)) from None
        spk = payout_script(to)
        if spk in own: raise FieldError(name('to', i), 'That is the address of this vault, or of its change vault. A vault is '
                                                       'spent once: send any change to a new vault, with "the rest goes to a new vault".')
        if spk in seen: raise FieldError(name('to', i), f'This address is paid in row {seen[spk] + 1} already: pay it once, with the sum.')
        seen[spk] = i
        sats = str(r.get('sats') if r.get('sats') is not None else '').strip().replace(',', '')
        out.append((to, amount(sats, 'amount', name('sats', i)) if sats else None))
    empty = [i for i, (_, v) in enumerate(out) if v is None]
    if change and empty:
        raise FieldError(name('sats', empty[0]), 'Enter an amount for each address: the rest goes to the new vault, as change.')
    if not change and not empty:
        raise FieldError(name('sats', len(out) - 1), 'Leave one amount empty: that address gets the rest, after the fee. Or send '
                                                     'the rest to a new vault, as change.')
    if len(empty) > 1: raise FieldError(name('sats', empty[1]), 'One address only can take the rest: enter an amount here.')
    return out, change, name


def spend_plan(b, r):
    """What the spend asked for pays, checked against the coin the vault holds and the fee at rate r: dict(rows, change,
    vbytes, fee, held, rest, tos), tos the --to values of the command, in order, the rest last but for the change
    vault's address. FieldError for a field to fix, Confirm for a fee or a change that looks like a slip."""
    rows, change, name = recipients(b)
    mode, level = STATE['mode'], STATE['level']
    vb = spend_vbytes(mode, level, [t for t, _ in rows], change)
    fee = math.ceil(r * vb)
    if mode == 'segwit': held = int(read_text('outpoint').split()[1])
    else: held = _parse(read_text('funding')).outputs[legacy_lock_out(read_text('funding'), b.get('one_output_ok') or False)[1]][0]
    for i, (to, v) in enumerate(rows):
        if v is not None and v < txm.dust(payout_script(to)):
            raise FieldError(name('sats', i), f'At least {txm.dust(payout_script(to))} sats: nodes relay no less to an address like this.')
    rest = held - fee - sum(v for _, v in rows if v)
    if change:
        later = spend_vbytes('segwit', change_level(level))           # the change vault's own spend, to one address
        if rest < later + txm.dust(CHANGE_SPK):
            raise FieldError(name('sats', len(rows) - 1),
                             f'The vault holds {held:,} sats: after these amounts and a fee of {fee:,}, {max(rest, 0):,} would be '
                             f'left as change, too little for a vault of its own, whose spend takes about {later:,} vB. Lower an '
                             'amount, or give the rest to one of the addresses.')
        if 2 * math.ceil(r * later) > rest and b.get('small_change_ok') != rest:
            raise Confirm('small_change_ok', f'The change would be {rest:,} sats. Spending it later from its own vault takes about '
                                             f'{later:,} vB: {math.ceil(r * later):,} sats at {r:g} sat/vB, more than half of it. '
                                             'Send it to a new vault all the same?', rest)
    else:
        i = next(i for i, (_, v) in enumerate(rows) if v is None)
        if rest < txm.dust(payout_script(rows[i][0])):
            if len(rows) == 1: raise FieldError('fee_rate', f'The vault holds {held:,} sats: a fee of {fee:,} leaves too little to pay out.')
            raise FieldError(name('sats', i), f'The vault holds {held:,} sats: after the other amounts and a fee of {fee:,}, '
                                              f'{max(rest, 0):,} would be left for this address, too little to pay out.')
        rows = [(t, rest if v is None else v) for t, v in rows]
    fee_asked(b, fee, r, held, 'the spend')
    tos = [f'{t}:{v}' if v is not None else t for t, v in rows]
    return dict(rows=rows, change=change, vbytes=vb, fee=fee, held=held, rest=rest, tos=tos)


def api_spend_size(b):
    """The spend's virtual bytes when it pays these addresses (b['outputs'], or b['to']), and a change vault with
    b['change'], for the fee shown beside the rate. An address not filled in yet counts as P2WPKH."""
    rows = b.get('outputs')
    tos = [b.get('to')] if rows is None else [str((r or {}).get('to') or '').strip() for r in rows if isinstance(r, dict)][:MAX_OUTPUTS]
    for i, t in enumerate(tos):
        if t:
            try: pay_to(t)
            except FieldError as e: raise FieldError('to' if rows is None else f'to_{i}', str(e)) from None
    change = b.get('change') is True and STATE['mode'] == 'segwit'
    return {'vbytes': spend_vbytes(STATE['mode'], STATE['level'], [t or None for t in tos] or None, change)}


UNMINED = ('This vault\'s funding is not known to be mined: the check in step 2 asks mempool.space. A vault is spent once. If '
           'the payment is replaced or never mined, the spend built now can never be used, and the vault cannot build '
           'another. Build the spend now all the same?')


def api_spend(b):
    if not os.path.exists(path('lock')): raise ValueError('set up the secrets first')
    not_spent()                                       # the command refuses a second spend too: here, before anything runs
    if not read_text('funding'): raise ValueError('the funding transaction comes first (step 2)')
    r = rate(b.get('fee_rate'), 'fee')
    if STATE['mode'] == 'segwit' and r < 1: raise FieldError('fee_rate', RELAY_FLOOR)
    recipients(b)                                     # what to fix in the rows first, before any question
    if STATE['network'] == 'main':
        funding_txid = _parse(read_text('funding')).txid()
        if 'expected_funding' in b and b['expected_funding'] != funding_txid:
            raise ValueError('the funding transaction changed; review it before spending')
        if (STATE['folder'], funding_txid) not in FUNDING_MINED and b.get('unmined_ok') is not True:
            raise Confirm('unmined_ok', UNMINED)
    agreed = b.get('one_output_ok') or False
    parent, network = STATE['folder'], STATE['network']
    if STATE['mode'] == 'legacy':
        t = _parse(read_text('funding'))
        fid, vout = legacy_lock_out(read_text('funding'), agreed)
        plan = spend_plan(b, r)
        return run_job('spend', ['legacy', 'spend', path('lock'), '--funding', path('funding'), '--to', plan['tos'][0],
                                 '--fee', plan['fee'], '--outpoint', f'{fid}:{vout}'])
    op, sats = read_text('outpoint').split()
    if read_text('funding'):                          # paid more than once: asked, unless this transaction was agreed to
        _paying(_parse(read_text('funding'), op.split(':')[0]), vault_address(), 'the vault\'s address', agreed, int(op.split(':')[1]))
    plan = spend_plan(b, r)

    def spend(child):
        tos = plan['tos'] + ([vault_address(child)] if child else [])
        return ['p2wsh', 'spend', path('lock', parent), '--outpoint', op, '--amount', sats] + \
            [x for t in tos for x in ('--to', t)] + ['--fee', plan['fee'], '--funding', path('funding', parent)]

    def spent(code, out):
        if code == 0: settle_change(parent)
    if not plan['change']: return run_job('spend', spend(None), done=spent)
    child = change_vault(parent)
    if child:                                         # made by an earlier try that signed nothing: taken again
        return run_job('spend', spend(child), done=spent)
    child, level = next_vault(), change_level(STATE['level'])
    os.makedirs(child)                                # its name is taken from now on

    def then(code, out):
        if not keep_change_vault(parent, child, level, network, out):
            JOB['log'].append('not signed: the change vault could not be made sound, and nothing was spent'); return None
        JOB['log'].append(f'the change vault: {child}, SegWit PQSB at level {level}')
        return spend(child), spent, None
    return run_job('spend', ['p2wsh', 'new', path('lock', child), '--level', level, '--network', network], then=then)


# ---------------------------------------------------------------- the page's own regtest node
class RegtestNode(check.Node):
    """A regtest node with a funded wallet, its chain and wallet kept in the vaults folder (.regtest-node), so that a
    regtest vault funded today can still be spent after the page restarts. It runs while the page runs.
    The page and the CLI share it: when the node of this vaults folder already runs, started by the other one, this
    uses it and leaves it running (owned is False); the one that started it stops it."""
    PORT = 18781

    def __init__(self, bin_dir, datadir):                                # noqa: super().__init__ makes a throwaway node
        binary = check.binary_in(bin_dir, 'bitcoind')
        if not binary: raise ValueError('the regtest node needs Bitcoin Core: set the folder that holds bitcoind')
        os.makedirs(datadir, exist_ok=True)
        self.dir, self.port, self.wallet, self.proc, self.owned = datadir, self.PORT, None, None, False
        cookie = os.path.join(datadir, 'regtest', '.cookie')
        if self._answers(cookie):                                        # this folder's node, started by the page or CLI
            self._wallet(); return
        if self._port_taken():
            raise ValueError(f'another regtest node, of another vaults folder, holds port {self.PORT}: stop it first, '
                             'or pay and mine by hand')
        self.owned = True
        self.proc = subprocess.Popen([binary, '-regtest', f'-datadir={datadir}', f'-rpcport={self.PORT}',
                                      '-listen=0', '-server=1', '-fallbackfee=0.0002', '-printtoconsole=0'],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(240):
            if self.proc.poll() is not None: raise ValueError('bitcoind stopped at once: is another node using this folder or port?')
            if self._answers(cookie): break
            time.sleep(0.25)
        else:
            self.stop(); raise ValueError('bitcoind did not start')
        self._wallet()

    def _answers(self, cookie):
        """Whether the node of this folder answers on the port, with the cookie it wrote."""
        if not os.path.exists(cookie): return False
        try:
            with open(cookie, 'rb') as f: self.auth = base64.b64encode(f.read()).decode()
            self.call('getblockcount'); return True
        except Exception:                                                          # noqa: BLE001
            return False

    def _port_taken(self):
        import socket
        with socket.socket() as c:
            c.settimeout(1)
            return c.connect_ex(('127.0.0.1', self.PORT)) == 0

    def _wallet(self):
        if 'pqsb' not in self.call('listwallets'):
            try: self.call('loadwallet', 'pqsb')
            except RuntimeError: self.call('createwallet', 'pqsb')
        self.wallet = 'pqsb'
        self.addr = self.call('getnewaddress')
        if self.call('getbalance') < 1: self.call('generatetoaddress', 101, self.addr)

    def alive(self):
        try: self.call('getblockcount'); return True
        except OSError: return False

    def stop(self):                                                        # keeps the chain and the wallet
        if not self.owned: return                                          # the page or the CLI that started it stops it
        try: self.call('stop')
        except Exception: pass                                                     # noqa: BLE001
        try: self.proc.wait(timeout=30)
        except Exception: self.proc.kill()                                         # noqa: BLE001


NODE = None


def stop_node():
    global NODE
    if NODE: NODE.stop(); NODE = None


atexit.register(stop_node)


def node_log(lines):
    """What the node did, in the output panel."""
    with JOB_LOCK:
        if JOB['running']: return
        JOB.update(kind='regtest node', running=False, code=0, log=list(lines), started=time.time(), ended=time.time())


def need_node():
    if STATE['network'] != 'regtest': raise ValueError('the regtest node works on regtest only')
    if not NODE: raise ValueError('start the regtest node first')


def api_node(b):
    """Starts or stops the page's regtest node."""
    global NODE
    if b.get('stop'):
        stop_node(); node_log(['regtest node stopped; its chain and wallet are kept for next time']); return
    if STATE['network'] != 'regtest': raise ValueError('the regtest node works on regtest only')
    if NODE: return
    bin_dir = STATE['bitcoin_bin']
    NODE = RegtestNode(bin_dir, os.path.join(STATE['home'], '.regtest-node'))
    node_log([f'regtest node {"started" if NODE.owned else "already running (the CLI started it), used as it is"}: '
              f'block {NODE.call("getblockcount")}, wallet {NODE.call("getbalance"):,.8f} BTC',
              f'its chain and wallet are kept in {NODE.dir}'])


def api_node_pay(b):
    """Pays the vault from the node's wallet and mines the payment: for SegWit the payment is the funding; for Legacy it
    pays the deposit address, and legacy fundtx builds the funding from it."""
    need_node()
    sats = amount(b.get('sats'), 'amount')
    if not os.path.exists(path('lock')): raise ValueError('set up the secrets first')
    if read_text('funding'): raise ValueError('this vault is funded already')
    not_spent(); awaits_change()
    to = vault_address() if STATE['mode'] == 'segwit' else api_deposit({})['address']
    txid = NODE.call('sendtoaddress', to, round(sats / 1e8, 8)); NODE.call('generatetoaddress', 1, NODE.addr)
    raw = NODE.call('gettransaction', txid)['hex']
    if STATE['mode'] == 'segwit':
        got = api_lock_paid({'txid': txid, 'hex': raw})
        node_log([f'paid {sats:,} sats from the regtest wallet to the vault: {txid}', f'mined in block {NODE.call("getblockcount")}',
                  f'funding taken: {got["outpoint"]}'])
        return got
    return api_deposit_paid({'txid': txid, 'hex': raw, 'fee_rate': b.get('fee_rate') or 2})


def legacy_mined():
    """Legacy, on the regtest node: whether the vault's funding is in the chain with its coin unspent, and whether its
    spend is."""
    raw = vault_spend()
    spend = _parse(raw) if raw else None
    if spend:
        if not spend.inputs: raise ValueError('the Legacy spend has no funding input')
        coin = spend.inputs[0]                     # the exact outpoint signed, even after a lock-only restore
        fid, vout = coin.txid, coin.vout
    else:
        vault = vault_checked()
        if not vault or not vault['coin']: return False, False
        fid, vout, _ = vault['coin']
    funded = NODE.call('gettxout', fid, vout, False) is not None
    return funded, bool(spend) and node_confirmations(spend) is not None


def funding_mined():
    """For the page: whether the regtest node has mined this Legacy vault's funding."""
    if not (NODE and STATE['mode'] == 'legacy'): return False
    try: return any(legacy_mined())
    except Exception: return False                                                 # noqa: BLE001


def api_node_mine(b):
    """Mines the vault's funding (Legacy) or spend in a block of the node: a SegWit spend goes through its mempool; the
    nonstandard Legacy transactions go straight into a block. With if_needed, a funding that is mined already is no
    error."""
    need_node()
    what = b.get('what')
    if what not in ('funding', 'spend'): raise ValueError('mine: the funding or the spend')
    raw = vault_spend() if what == 'spend' else read_text(what)
    if not raw: raise ValueError(f'no {what} transaction in this vault yet')
    txid = txm.parse_tx(bytes.fromhex(raw)).txid()
    if what == 'spend' and STATE['mode'] == 'segwit':
        NODE.call('sendrawtransaction', raw); NODE.call('generatetoaddress', 1, NODE.addr)
        how = 'accepted by the mempool under the default relay rules, then mined'
    else:
        block, how = [raw], 'mined straight into a block (nonstandard)'
        funded, spent = legacy_mined()
        if what == 'funding' and (funded or spent) and b.get('if_needed'): return {'txid': txid, 'mined': False}
        if what == 'funding' and (funded or spent):
            raise ValueError('the funding is mined already' + (', and its spend too' if spent else ': go on to the spend'))
        if what == 'spend' and spent: raise ValueError('this spend is mined already')
        if what == 'spend' and not funded:
            funding = read_text('funding')
            if not funding:
                raise ValueError(f'The funding output is unavailable on this regtest node. Restore {FILES["funding"]} '
                                 'if the funding transaction still needs to be mined.')
            block, how = [funding, raw], 'mined straight into a block with its funding, which was not mined yet (nonstandard)'
        NODE.call('generateblock', NODE.addr, block)
    conf, height = NODE.call('getrawtransaction', txid, True, NODE.call('getbestblockhash')).get('confirmations'), NODE.call('getblockcount')
    if what == 'spend': write_file('mined', f'{txid} {height}')
    node_log([f'{what} {txid}', f'{how}: block {height}, {conf} confirmation'])
    return {'txid': txid, 'height': height}


def node_state():
    global NODE
    if NODE and not NODE.owned and not NODE.alive(): NODE = None       # its owner, the CLI, stopped it
    if not NODE: return None
    try: return dict(height=NODE.call('getblockcount'), balance=NODE.call('getbalance'), address=NODE.addr)
    except Exception: return dict(height=None, balance=None, address=None)                       # noqa: BLE001


def state():
    settle()                                       # before the look: what it writes is then what the look sees
    with one_look(): return _state()


def settle():
    """A spend built with change is the change vault's funding: kept there once the spend is (settle_change), seen from
    either vault, so that a step cut short in between is finished at the next look."""
    if not (os.path.exists(path('change')) or os.path.exists(path('change_of'))): return    # most vaults: nothing read
    try:
        if vault_problem(): return
        if read_text('change'): settle_change(STATE['folder'])
        parent = change_of()
        if parent and not vault_problem(parent): settle_change(parent)
    except (OSError, ValueError): pass             # the look says what is wrong with the files


def _state():
    mode, level = STATE['mode'], STATE['level']
    job = dict(kind=JOB['kind'], running=JOB['running'], code=JOB['code'], log=JOB['log'][-400:],     # first: the files
               seconds=round((JOB['ended'] or time.time()) - JOB['started'], 1) if JOB['started'] else None)  # below are newer
    home = STATE['home']
    name = os.path.relpath(STATE['folder'], home) if STATE['folder'].startswith(home) else STATE['folder']
    problem = vault_problem()                      # a damaged vault shows no address to pay
    got = None if problem else vault_checked()
    if got and got['fault']: problem, got = problem_of(got), None             # changed between the two looks
    spent = bool(read_text('spend') or (got and got['spent_by']))                # nor does a vault that has its spend
    parent = None if problem else change_of()                                    # nor one that waits for change
    return dict(settings=dict(STATE), levels=LEVELS, default_level=DEFAULT_LEVEL, files={k: os.path.exists(path(k)) for k in FILES},
                vaults=vaults(), vault=name, problem=problem,
                folder_kind=folder_kind(), lock_kind=got.get('lock_kind') if got else None,
                address=got['address'] if got and not got['fault'] and not spent and not parent else '',
                change=None if problem else change_info(), change_of=os.path.relpath(parent, STATE['home']) if parent else None,
                change_from=_named(_beside(STATE['folder'], read_text('change_of'))),
                deposit='' if problem or spent else published_deposit(),
                outpoint=read_text('outpoint'), unsigned=read_text('unsigned'), funding=read_text('funding'),
                spend='' if problem else vault_spend(), funding_mined=False if problem else funding_mined(),
                spend_mined=None if problem else spend_mined(),
                machine=rates_of('auto', mode)[1], push_pages=PUSH_PAGES,
                vbytes=dict(funding=funding_vbytes(level) if mode == 'legacy' else None, spend=spend_vbytes(mode, level)),
                solver=build_name() or 'none built' + (': Python on every core' if mode == 'legacy' else ''),
                verifier=os.path.exists(check.VERIFIER),
                hardware=[dict(key=k, label=lbl) for k, lbl in hardware_choices()],
                estimate=estimate_now(), table=estimates_table(mode), node=node_state(), job=job,
                explorer=dict(url=STATE['explorer'], **vault_txids()))


# ---------------------------------------------------------------- the Explorer tab
def _index_is_url(src):
    u = urlparse(src)
    return bool(u.hostname) and u.username is None and u.password is None and (
        u.scheme == 'https' or (u.scheme == 'http' and u.hostname in ('127.0.0.1', 'localhost', '::1')))


class IndexRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old, new = urlparse(req.full_url), urlparse(newurl)
        if not _index_is_url(newurl) or (old.scheme, old.netloc) != (new.scheme, new.netloc):
            raise ValueError('the index redirected to another origin; configure its final URL directly')
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def explorer_index():
    """(the explorer's index as bytes, a note or None), from the address or file in the settings. A URL is asked with the
    ETag and date of the copy kept, so an index that has not changed costs its server a 304 and no download. When the
    address does not answer, the copy kept is shown with a note; with no copy, ValueError says why."""
    src = STATE['explorer']
    if not _index_is_url(src):
        try:
            with open(os.path.expanduser(src), 'rb') as f: body = f.read(INDEX_MAX + 1)
        except OSError as e:
            raise ValueError(f'cannot read {src}: {e.strerror}')
        if len(body) > INDEX_MAX: raise ValueError(f'{src} is over {INDEX_MAX >> 20} MB: not an index')
        return body, None
    with _INDEX_LOCK:
        kept = _INDEX if _INDEX['src'] == src else None
        hdr = {'User-Agent': 'pqsb-app', 'Accept': 'application/json'}
        if kept and kept['etag']: hdr['If-None-Match'] = kept['etag']
        if kept and kept['modified']: hdr['If-Modified-Since'] = kept['modified']
        try:
            opener = urllib.request.build_opener(IndexRedirect())
            with opener.open(urllib.request.Request(src, headers=hdr), timeout=20) as r:
                body = r.read(INDEX_MAX + 1)
                if len(body) > INDEX_MAX: raise ValueError(f'the answer is over {INDEX_MAX >> 20} MB: not an index')
                _INDEX.update(src=src, body=body, etag=r.headers.get('ETag'), modified=r.headers.get('Last-Modified'), at=time.time())
                return body, None
        except urllib.error.HTTPError as e:
            if e.code == 304 and kept: kept['at'] = time.time(); return kept['body'], None
            why = f'it answered HTTP {e.code}'
        except (urllib.error.URLError, OSError) as e:
            why = f'no answer ({getattr(e, "reason", e)})'
        if kept: return kept['body'], f'Could not refresh the index from {src}: {why}. Showing the copy from {round((time.time() - kept["at"]) / 60)} min ago.'
        raise ValueError(f'could not get the index from {src}: {why}')


def explorer_page():
    """The explorer page (explorer/index.html, the same file as the website) with the index written into it, so the page
    needs no request of its own."""
    with open(EXPLORER_PAGE, encoding='utf-8') as f: page = f.read()
    try:
        body, note = explorer_index()
        data = json.loads(body)
        if not isinstance(data, dict) or data.get('version') != 1 or not isinstance(data.get('entries'), list):
            raise ValueError('the file there is not an explorer index (python3 -m qsb2 scan writes one)')
        if note: data['load_note'] = note
        data['embedded'] = True                    # the page drops its own title and footer inside the tab
    except (ValueError, UnicodeDecodeError) as e:
        data = dict(version=1, chain='main', tip=None, updated=None, entries=[], mempool=[], layouts={}, load_error=str(e), embedded=True)
    # No <, > or & in the data's text: written as JSON escapes, nothing in the index can end or confuse this element
    js = json.dumps(data).replace('<', '\\u003c').replace('>', '\\u003e').replace('&', '\\u0026')
    tag = '<script id="data" type="application/json">' + js + '</script>\n'
    at = page.index("<script>\n'use strict';")
    return page[:at] + tag + page[at:]


def api_explorer(b):
    """Where the Explorer tab gets its index: an https:// address, or an index.json on this computer."""
    src = str(b.get('url', '')).strip()
    if not src: raise ValueError('give the address of index.json, or a file on this computer')
    if src.startswith('http://') and not _index_is_url(src): raise ValueError('use an https:// address (http only for this computer)')
    if not _index_is_url(src):
        full = os.path.expanduser(src)
        if not os.path.isfile(full): raise ValueError(f'no file at {src}')
        src = os.path.abspath(full)
    STATE['explorer'] = src


def vault_txids():
    """The current vault's funding and spend txids, for the Explorer tab's links: mainnet only, as the index is."""
    out = dict(funding=None, spend=None)
    if STATE['network'] != 'main': return out
    for k in out:
        raw = vault_spend() if k == 'spend' else read_text(k)
        try: out[k] = txm.parse_tx(bytes.fromhex(raw)).txid() if raw else None
        except (ValueError, IndexError): pass
    return out


ROUTES = {'/api/settings': api_settings, '/api/new': api_new, '/api/deposit': api_deposit, '/api/fetch': api_fetch,
          '/api/deposit_paid': api_deposit_paid, '/api/lock_paid': api_lock_paid, '/api/fundtx': api_fundtx,
          '/api/funding': api_funding, '/api/spend': api_spend, '/api/spend_size': api_spend_size,
          '/api/measure': api_measure, '/api/vault': api_vault, '/api/node': api_node, '/api/node/pay': api_node_pay,
          '/api/node/mine': api_node_mine, '/api/explorer': api_explorer, '/api/funding_status': api_funding_status,
          '/api/spend_status': api_spend_status}
VAULT_FREE = (api_settings, api_vault, api_explorer, api_node, api_measure, api_spend_size)   # not steps of the open vault


def check_selection(body):
    if 'expected_folder' in body and body['expected_folder'] != STATE['folder']:
        raise ValueError('the selected vault changed; review the action in the current vault')


def dispatch(fn, body):
    if not isinstance(body, dict): raise ValueError('expected a JSON object')
    if fn is api_spend_status: return fn(body)  # takes a snapshot before its network call
    with VAULT_LOCK:
        check_selection(body)
        if JOB['running'] and fn not in (api_settings, api_funding_status, api_fetch, api_spend_size, api_explorer):
            return 'another step is still running'
        if fn not in VAULT_FREE: sound_vault()                  # a damaged vault: said, and nothing run or written in it
        return fn(body)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):                        # quiet
        pass

    def _host_ok(self):
        port = self.server.server_address[1]
        return self.headers.get('Host') in (f'127.0.0.1:{port}', f'localhost:{port}')

    def _send(self, code, body, kind='application/json', csp=APP_CSP):
        data = body if isinstance(body, bytes) else (json.dumps(body) if kind == 'application/json' else body).encode()
        self.send_response(code)
        self.send_header('Content-Type', kind + '; charset=utf-8')
        self.send_header('Cache-Control', 'no-store')
        self.send_header('Content-Security-Policy', csp)
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('Referrer-Policy', 'no-referrer')
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        if not self._host_ok(): return self._send(403, {'error': 'host'})
        if u.path == '/':
            if not secrets.compare_digest(parse_qs(u.query).get('t', [''])[0], TOKEN):
                return self._send(403, 'Open the address that tools/pqsb_app.py printed.', 'text/plain')
            return self._send(200, PAGE.replace('__TOKEN__', TOKEN).replace('__EXPLORER_KEY__', EXPLORER_KEY).replace('__EXPLAINER_KEY__', EXPLAINER_KEY), 'text/html')
        if u.path == '/explorer':                    # the Explorer tab's page: its own key, never TOKEN, and sandboxed
            if not secrets.compare_digest(parse_qs(u.query).get('k', [''])[0], EXPLORER_KEY):
                return self._send(403, 'Open the Explorer tab of the builder.', 'text/plain')
            return self._send(200, explorer_page(), 'text/html', csp=EXPLORER_CSP)
        if u.path == '/explainer':                   # the How it works tab: a page in this folder, its fonts written in
            if not secrets.compare_digest(parse_qs(u.query).get('k', [''])[0], EXPLAINER_KEY):
                return self._send(403, 'Open the address that tools/pqsb_app.py printed.', 'text/plain')
            with open(EXPLAINER_PAGE, 'rb') as f: return self._send(200, f.read(), 'text/html', csp=EXPLAINER_CSP)
        if u.path == '/api/state':
            if not secrets.compare_digest(self.headers.get('X-Token', ''), TOKEN): return self._send(403, {'error': 'token'})
            try:
                with VAULT_LOCK: snapshot = state()
            except Exception as e:                                        # noqa: BLE001  said on the page, never a silence
                return self._send(500, {'error': f'{type(e).__name__}: {e}'})
            return self._send(200, snapshot)
        self._send(404, {'error': 'not found'})

    def do_POST(self):
        if not self._host_ok() or not secrets.compare_digest(self.headers.get('X-Token', ''), TOKEN):
            return self._send(403, {'error': 'token or host'})
        fn = ROUTES.get(urlparse(self.path).path)
        if not fn: return self._send(404, {'error': 'not found'})
        try:
            n = int(self.headers.get('Content-Length', 0))
            got = dispatch(fn, json.loads(self.rfile.read(n) or b'{}'))
            if isinstance(got, str): return self._send(409, {'error': got})
            self._send(200, dict(ok=True, **(got or {})))
        except Confirm as e:                                              # to ask first: sent again with e.key once agreed
            self._send(409, {'error': str(e), 'confirm': e.key, 'value': e.value})
        except FieldError as e:
            self._send(400, {'error': str(e), 'field': e.field})
        except (ValueError, json.JSONDecodeError) as e:
            self._send(400, {'error': str(e)})
        except RuntimeError as e:                                         # the regtest node refused a call
            self._send(400, {'error': f'the regtest node refused it: {e}'})
        except OSError as e:                                              # the regtest node did not answer
            self._send(400, {'error': f'the regtest node did not answer ({e}): stop it and start it again'})
        except Exception as e:                                            # noqa: BLE001  never leave the page unanswered
            self._send(500, {'error': f'{type(e).__name__}: {e}'})


PAGE = r'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Practical Quantum Safe Bitcoin</title>
<style>
/* Espresso: cream ground, espresso ink, caramel accent. An Operate surface: standard controls, the brand in palette and detail.
   Signature move: the time table is the picker, its row the level and its column the hardware. */
:root { color-scheme: light; --bg: #fff7ef; --surface: #fffaf5; --tint: #fcebde; --ink: #270903; --muted: #6b4a3a;
  --line: #e8cfb8; --line-strong: #d4b28b; --accent: #b67237; --btn: #270903; --btn-ink: #fff7ef; --sel: #f6dcc3;
  --ok: #3e7448; --ok-bg: #e6f0e3; --bad: #a63a24; --bad-bg: #f9e1da; --log-bg: #270903; --log-ink: #fcebde;
  --text: 'PP Neue Montreal', 'Inter', system-ui, -apple-system, 'Segoe UI', sans-serif;
  --mono: 'IBM Plex Mono', ui-monospace, 'SF Mono', Menlo, monospace; }
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) { color-scheme: dark; --bg: #1a0904; --surface: #25110a;
  --tint: #2e170d; --ink: #fff7ef; --muted: #dcc0ab; --line: #40251a; --line-strong: #5a3828; --accent: #de9e67; --btn: #fcebde;
  --btn-ink: #270903; --sel: #4a2615; --ok: #8fc79a; --ok-bg: #1d2d1f; --bad: #ee8a6b; --bad-bg: #3a1a12; --log-bg: #120502; --log-ink: #f3dcc6; } }
:root[data-theme="dark"] { color-scheme: dark; --bg: #1a0904; --surface: #25110a; --tint: #2e170d; --ink: #fff7ef; --muted: #dcc0ab;
  --line: #40251a; --line-strong: #5a3828; --accent: #de9e67; --btn: #fcebde; --btn-ink: #270903; --sel: #4a2615; --ok: #8fc79a;
  --ok-bg: #1d2d1f; --bad: #ee8a6b; --bad-bg: #3a1a12; --log-bg: #120502; --log-ink: #f3dcc6; }
* { box-sizing: border-box; min-width: 0; }
html { accent-color: var(--accent); }
body { margin: 0; background: var(--bg); color: var(--ink); font: 15px/1.5 var(--text); -webkit-font-smoothing: antialiased; }
::selection { background: var(--sel); color: var(--ink); }
main { max-width: 1180px; margin: 0 auto; padding: 32px 16px 72px; display: grid; gap: 16px; }
h1 { font-size: 28px; line-height: 1.1; letter-spacing: -0.02em; font-weight: 500; margin: 0; }
h2 { font-size: 18px; line-height: 1.25; font-weight: 500; margin: 0; }
h3 { font-size: 15px; font-weight: 500; margin: 16px 0 6px; }
p { margin: 0; }
a { color: var(--ink); text-decoration-color: var(--accent); text-underline-offset: 3px; text-decoration-thickness: 1.5px; }
.top { display: flex; justify-content: space-between; align-items: end; gap: 8px 24px; flex-wrap: wrap; padding-bottom: 4px; }
.top p { color: var(--muted); margin-top: 6px; max-width: 60ch; }
h1 { display: flex; align-items: center; gap: 10px; }
.logo { width: 30px; height: 30px; flex: none; }
.top p.caution { color: var(--ink); font-size: 14px; padding: 6px 10px; border: 1px solid var(--line-strong); border-radius: 8px; background: var(--tint); display: inline-block; max-width: none; }
.top > div { flex: 1 1 auto; }
.titlerow { display: flex; justify-content: space-between; align-items: center; gap: 12px 24px; }
.by { flex: none; display: inline-flex; align-items: center; gap: 8px; color: var(--ink); text-decoration: none; font-size: 12px; white-space: nowrap; }
.by span { color: var(--muted); letter-spacing: .02em; }
.by svg { height: 30px; width: auto; display: block; }
.by:hover span { color: var(--ink); }
.status { font: 13px/1.4 var(--mono); color: var(--muted); text-align: right; }
.card { background: var(--surface); border: 1px solid var(--line); border-radius: 12px; padding: 20px; }
.card > h2 + * { margin-top: 12px; }
.mute { color: var(--muted); } .ok { color: var(--ok); } .warn { color: var(--bad); }
.hidden { display: none !important; }
.modes { border: 0; padding: 0; margin: 14px 0 0; display: grid; grid-template-columns: repeat(auto-fit, minmax(240px, 1fr)); gap: 10px; }
.modes legend { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); }
.mode { position: relative; display: grid; gap: 2px; padding: 14px 16px 14px 44px; border: 1px solid var(--line-strong); border-radius: 10px;
  background: var(--bg); cursor: pointer; transition: border-color .15s, background .15s; }
.mode:hover { border-color: var(--accent); }
.mode input { position: absolute; left: 16px; top: 17px; width: 16px; height: 16px; margin: 0; }
.mode b { font-weight: 500; font-size: 16px; }
.mode span { color: var(--muted); font-size: 13px; }
.mode:has(input:checked) { border-color: var(--ink); background: var(--tint); box-shadow: inset 0 0 0 1px var(--ink); }
.mode:has(input:focus-visible) { outline: 2px solid var(--accent); outline-offset: 2px; }
.net { display: inline-flex; margin-top: 14px; padding: 3px; border: 1px solid var(--line-strong); border-radius: 10px; background: var(--bg); }
.net label { position: relative; display: block; cursor: pointer; }
.net input { position: absolute; opacity: 0; inset: 0; margin: 0; cursor: pointer; }
.net span { display: block; min-width: 108px; padding: 8px 16px; border-radius: 7px; text-align: center; font: 500 15px var(--text); color: var(--muted); transition: background .15s, color .15s; }
.net label:hover span { color: var(--ink); }
.net input:checked + span { background: var(--btn); color: var(--btn-ink); }
.net input:focus-visible + span { outline: 2px solid var(--accent); outline-offset: 2px; }
.reg { margin-top: 12px; padding: 14px 16px; border-radius: 10px; background: var(--tint); }
.reg .grid { margin-top: 10px; }
.nodebar { display: flex; justify-content: space-between; align-items: center; gap: 10px 16px; flex-wrap: wrap; margin-top: 12px;
  padding-top: 12px; border-top: 1px solid var(--line-strong); }
.nodebar .row { margin-top: 0; }
.dot { display: inline-block; width: 8px; height: 8px; margin-right: 8px; border-radius: 50%; background: var(--line-strong); vertical-align: 1px; }
.dot.on { background: var(--ok); }
.nodepay { padding: 14px 16px; border-radius: 10px; background: var(--tint); }
.nodepay .row { margin-top: 10px; align-items: end; } .nodepay label { flex: 0 1 200px; }
.grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px 14px; margin-top: 14px; }
.wide { grid-column: 1 / -1; }
@media (min-width: 700px) { .picks { grid-template-columns: minmax(0, 1fr) minmax(0, 2fr) minmax(0, 1fr); } }
label { display: block; font-size: 13px; color: var(--muted); }
input:not([type=radio]), select, textarea { display: block; width: 100%; margin-top: 4px; min-height: 40px; padding: 8px 10px;
  border: 1px solid var(--line-strong); border-radius: 8px; background: var(--bg); color: var(--ink); font: 15px var(--text); }
input.code, textarea { font: 14px var(--mono); }
textarea { min-height: 72px; resize: vertical; }
input:focus-visible, select:focus-visible, textarea:focus-visible, button:focus-visible, summary:focus-visible, tr:focus-visible, th:focus-visible {
  outline: 2px solid var(--accent); outline-offset: 2px; }
::placeholder { color: var(--muted); opacity: 1; }
.note { margin-top: 12px; color: var(--muted); font-size: 14px; }
.row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; margin-top: 14px; }
button { min-height: 40px; padding: 8px 16px; border: 1px solid var(--btn); border-radius: 8px; background: var(--btn); color: var(--btn-ink);
  font: 500 15px var(--text); cursor: pointer; transition: opacity .15s, background .15s; }
button:hover:not(:disabled) { opacity: .88; }
button.quiet { background: transparent; color: var(--ink); border-color: var(--line-strong); }
button.quiet:hover:not(:disabled) { background: var(--tint); opacity: 1; }
button:disabled { opacity: .4; cursor: default; }
.est { font-size: 20px; line-height: 1.3; font-weight: 500; letter-spacing: -0.01em; max-width: 46ch; }
.tablewrap { overflow-x: auto; margin: 14px -20px 0; padding: 0 20px; }
table { border-collapse: collapse; width: 100%; font-size: 14px; }
th, td { text-align: right; padding: 8px 10px; border-bottom: 1px solid var(--line); white-space: nowrap; }
th:first-child, td:first-child { text-align: left; padding-left: 8px; }
th { color: var(--muted); font-weight: 500; font-size: 13px; vertical-align: bottom; white-space: normal; line-height: 1.3; }
th.hw { cursor: pointer; border-radius: 8px 8px 0 0; } th.hw:hover { color: var(--ink); }
td { font-variant-numeric: tabular-nums; } td.tries { font-family: var(--mono); font-size: 13px; color: var(--muted); }
tbody tr { cursor: pointer; } tbody tr:hover td { background: var(--tint); }
.pick { background: var(--tint); } th.pick { color: var(--ink); }
tr.on td { background: var(--sel); font-weight: 500; } tr.on td.pick { background: var(--sel); }
.vhead { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; }
.vhead button { margin: 0; }
.vtools { display: flex; justify-content: space-between; align-items: center; gap: 10px 16px; flex-wrap: wrap; margin-top: 14px; }
.fwrap { position: relative; }
.fbtn { display: inline-flex; align-items: center; gap: 8px; min-height: 36px; padding: 6px 12px; }
.fbtn svg { width: 16px; height: 16px; }
.fbtn[aria-expanded="true"], .fbtn.on { background: var(--tint); border-color: var(--ink); }
.fmenu { position: absolute; top: calc(100% + 6px); left: 0; z-index: 10; min-width: 220px; padding: 6px; background: var(--surface);
  border: 1px solid var(--line-strong); border-radius: 10px; box-shadow: 0 10px 28px rgba(39, 9, 3, .16), 0 2px 4px rgba(39, 9, 3, .08); }
.fitem { display: flex; width: 100%; gap: 10px; align-items: center; min-height: 40px; padding: 8px 10px; margin: 0; border: 0;
  border-radius: 7px; background: transparent; color: var(--ink); font: 15px var(--text); text-align: left; }
.fitem:hover, .fitem:focus-visible { background: var(--tint); opacity: 1; outline-offset: -2px; }
.fitem .box { width: 18px; height: 18px; flex: none; display: grid; place-items: center; border: 1px solid var(--line-strong);
  border-radius: 5px; background: var(--bg); color: var(--btn-ink); }
.fitem .box svg { width: 12px; height: 12px; visibility: hidden; }
.fitem[aria-checked="true"] .box { background: var(--btn); border-color: var(--btn); } .fitem[aria-checked="true"] .box svg { visibility: visible; }
.fsep { height: 1px; margin: 6px 4px; background: var(--line); }
.fitem.reset { color: var(--muted); font-size: 14px; }
.vlist { display: grid; gap: 8px; margin-top: 12px; }
.vrow { display: grid; grid-template-columns: minmax(72px, auto) minmax(0, 1fr) auto auto; gap: 4px 16px; align-items: center;
  width: 100%; min-height: 52px; padding: 10px 16px; text-align: left; border: 1px solid var(--line-strong); border-radius: 10px;
  background: var(--bg); color: var(--ink); font: 15px var(--text); transition: border-color .15s, background .15s; }
.vrow:hover { border-color: var(--accent); background: var(--bg); opacity: 1; }
.vrow[aria-current="true"] { border-color: var(--ink); background: var(--tint); box-shadow: inset 0 0 0 1px var(--ink); }
.vrow .vn { font: 500 14px var(--mono); } .vrow .vd { color: var(--muted); font-size: 14px; }
.vrow .vs { font-variant-numeric: tabular-nums; font-size: 14px; text-align: right; color: var(--muted); }
.chip { font-size: 12px; padding: 2px 8px; border-radius: 999px; border: 1px solid var(--line-strong); color: var(--muted); white-space: nowrap; background: var(--bg); }
.chip.funded { border-color: var(--accent); color: var(--ink); } .chip.spent { border-color: var(--ok); color: var(--ok); background: var(--ok-bg); }
.chip.damaged { border-color: var(--bad); color: var(--bad); }
body.damaged .work, body.damaged .panel { display: none !important; }
.chip.new { border-style: dashed; } .chip.spend { border-color: var(--accent); color: var(--ink); }
.fielderr { display: block; margin-top: 6px; padding: 6px 10px; border-radius: 6px; background: var(--bad-bg); border: 1px solid var(--bad);
  color: var(--ink); font-size: 13px; line-height: 1.4; }
[aria-invalid="true"] { border-color: var(--bad) !important; }
.vmore { margin-top: 14px; } .vmore select { margin-top: 0; }
.vempty { margin-top: 12px; padding: 14px 16px; border: 1px dashed var(--line-strong); border-radius: 10px; color: var(--muted); font-size: 14px; }
@media (max-width: 600px) { .vrow { grid-template-columns: minmax(0, 1fr) auto; } .vrow .vd { grid-column: 1 / -1; grid-row: 2; } .vrow .vs { display: none; } }
.vpath { font: 13px var(--mono); color: var(--muted); overflow-wrap: anywhere; }
.netrow { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 16px; }
.netrow .mute { margin-top: 14px; flex: 1 1 260px; font-size: 14px; }
.modes:disabled .mode { cursor: default; } .modes:disabled .mode:not(:has(input:checked)) { opacity: .5; }
.net:has(input:disabled) { opacity: .7; } .net:has(input:disabled) label { cursor: default; }
.workspace { display: grid; gap: 16px; }
@media (min-width: 1000px) { .workspace { grid-template-columns: minmax(0, 1.25fr) minmax(0, 1fr); align-items: start; }
  .out { position: sticky; top: 16px; } .out .log { max-height: calc(100vh - 120px); min-height: 380px; } }
.steptabs { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: 4px; padding: 4px; background: var(--bg);
  border: 1px solid var(--line); border-radius: 10px; }
.steptab { display: flex; gap: 10px; align-items: center; text-align: left; min-height: 52px; padding: 8px 10px; border: 0;
  border-radius: 7px; background: transparent; color: var(--ink); }
.steptab:hover:not(:disabled) { background: var(--tint); opacity: 1; }
.steptab[aria-selected="true"] { background: var(--surface); box-shadow: 0 1px 3px rgba(39, 9, 3, .10), 0 0 0 1px var(--line-strong); }
.steptab .tl { display: grid; line-height: 1.25; } .steptab b { font-weight: 500; font-size: 15px; }
.steptab small { font-size: 12px; color: var(--muted); } .steptab.done small { color: var(--ok); }
.mark { width: 28px; height: 28px; flex: none; border-radius: 50%; display: grid; place-items: center; font: 500 13px var(--text);
  border: 1px solid var(--line-strong); color: var(--muted); background: var(--bg); }
.steptab.now .mark { background: var(--btn); color: var(--btn-ink); border-color: var(--btn); }
.steptab.done .mark { background: var(--ok-bg); color: var(--ok); border-color: var(--ok); }
.panel { margin-top: 18px; }
.paneltitle { font-size: 20px; letter-spacing: -0.01em; }
.estline { margin-top: 2px; font-size: 15px; } .estline b { font-weight: 500; }
.running::before { content: ''; display: inline-block; width: 8px; height: 8px; margin-right: 8px; border-radius: 50%; background: var(--accent);
  vertical-align: 1px; animation: pulse 1.2s ease-in-out infinite; }
@keyframes pulse { 50% { opacity: .3; } }
.body > * + * { margin-top: 12px; }
.address { font: 15px/1.45 var(--mono); word-break: break-all; padding: 12px 14px; background: var(--tint); border: 1px solid var(--line); border-radius: 8px; }
.callout { padding: 10px 14px; border-radius: 8px; background: var(--tint); font-size: 14px; overflow-wrap: anywhere; }
.callout .row { margin-top: 10px; }
.rcpts { display: grid; gap: 10px; margin-top: 8px; }
.rrow { display: grid; grid-template-columns: minmax(0, 1fr) minmax(120px, 12em) auto; gap: 10px; align-items: end; }
.rrow button { min-height: 40px; }
@media (max-width: 640px) { .rrow { grid-template-columns: 1fr; } }
fieldset.rest { border: 0; padding: 0; margin: 14px 0 0; display: grid; gap: 6px; font-size: 14px; }
fieldset.rest legend { font-size: 13px; color: var(--muted); margin-bottom: 4px; }
fieldset.rest label { display: flex; gap: 8px; align-items: center; color: var(--ink); font-size: 14px; }
body.legacy .segonly, body:not(.legacy) .legonly { display: none; }
#luck { margin: 12px 0 16px; max-width: 78ch; }
.callout.ok { background: var(--ok-bg); color: var(--ink); }
pre { background: var(--tint); border-radius: 8px; padding: 10px 12px; overflow: auto; max-height: 120px; font: 12.5px/1.45 var(--mono);
  white-space: pre-wrap; word-break: break-all; margin: 0; }
details > summary { cursor: pointer; color: var(--ink); font-weight: 500; list-style-position: outside; }
details.inner { border-top: 1px solid var(--line); padding-top: 12px; }
details.inner > summary { font-size: 14px; }
details[open] > summary { margin-bottom: 10px; }
.tabs { display: flex; gap: 6px; }
.tabs button[aria-selected="true"] { background: var(--tint); border-color: var(--ink); }
.log { background: var(--log-bg); color: var(--log-ink); max-height: 300px; padding: 12px 14px; font-size: 12.5px; border-radius: 8px; margin-top: 12px; }
.jobline { display: flex; justify-content: space-between; gap: 12px; align-items: baseline; flex-wrap: wrap; }
#err { position: sticky; top: 8px; z-index: 5; padding: 10px 14px; border-radius: 8px; background: var(--bad-bg); color: var(--ink);
  border: 1px solid var(--bad); display: flex; justify-content: space-between; gap: 12px; align-items: center; }
#err button { min-height: 32px; padding: 4px 10px; }
@media (max-width: 600px) { main { padding-top: 20px; } .by { flex-direction: column; align-items: flex-end; gap: 2px; } .by svg { height: 24px; } .card { padding: 16px; } .tablewrap { margin: 14px -16px 0; padding: 0 16px; }
  .status { text-align: left; } th, td { padding: 7px 6px; } .steptab { flex-direction: column; align-items: flex-start; gap: 6px; } }
.viewbar { display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px 12px; }
body:not(.explore) #ex_reload { display: none; }
.views { display: inline-flex; padding: 3px; border: 1px solid var(--line-strong); border-radius: 10px; background: var(--bg); justify-self: start; }
.views button { min-width: 140px; min-height: 0; padding: 8px 16px; border: 0; border-radius: 7px; background: transparent; color: var(--muted); font: 500 15px var(--text); }
.views button:hover { color: var(--ink); opacity: 1; }
.views button[aria-selected="true"] { background: var(--btn); color: var(--btn-ink); }
body.explore main > :not(header):not(.viewbar):not(#explorer):not(#err) { display: none !important; }
body:not(.explore) #explorer { display: none; }
body.learn main > :not(header):not(.viewbar):not(#learn):not(#err) { display: none !important; }
body:not(.learn) #learn { display: none; }
#explorer .exbar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; }
#explorer .exbar:not(:has(button)) { display: none; }
#explorer .exlinks { display: flex; flex-wrap: wrap; gap: 8px; }
#explorer .exbar button { min-height: 36px; padding: 6px 14px; }
#ex_frame, #lr_frame { display: block; width: 100%; min-height: 640px; margin-top: 16px; border: 0; background: transparent; }
@media (max-width: 600px) { .viewbar .views { flex: 1 1 100%; } .views { display: flex; } .views button { flex: 1; min-width: 0; } }
@media (prefers-reduced-motion: reduce) { * { transition: none !important; } }
</style></head><body><main>
<div id="err" class="hidden" role="alert"><span id="err_text"></span><button class="quiet" onclick="hideErr()">Dismiss</button></div>

<header class="top">
  <div><div class="titlerow"><h1><svg class="logo" viewBox="0 0 64 64" aria-hidden="true"><path fill="#f7931a" d="M63.04 39.741c-4.274 17.143-21.638 27.575-38.783 23.301C7.12 58.768-3.313 41.404.962 24.262 5.234 7.117 22.597-3.317 39.737.957c17.144 4.274 27.576 21.64 23.302 38.784z"/><path fill="#fff" d="M46.11 27.441c.636-4.258-2.606-6.547-7.039-8.074l1.438-5.768-3.512-.875-1.4 5.616c-.922-.23-1.87-.447-2.812-.662l1.41-5.653-3.509-.875-1.439 5.766c-.764-.174-1.514-.346-2.242-.527l.004-.018-4.842-1.209-.934 3.75s2.605.597 2.55.634c1.422.355 1.68 1.296 1.636 2.042l-1.638 6.571c.098.025.225.061.365.117l-.37-.092-2.297 9.205c-.174.432-.615 1.08-1.609.834.035.051-2.552-.637-2.552-.637l-1.743 4.019 4.57 1.139c.85.213 1.683.436 2.502.646l-1.453 5.835 3.507.875 1.44-5.772c.957.26 1.887.5 2.797.726L27.504 50.8l3.511.875 1.453-5.823c5.987 1.133 10.49.676 12.384-4.739 1.527-4.36-.076-6.875-3.226-8.515 2.294-.529 4.022-2.038 4.483-5.155zM38.087 38.69c-1.086 4.36-8.426 2.003-10.807 1.412l1.928-7.729c2.38.594 10.011 1.77 8.88 6.317zm1.085-11.312c-.99 3.966-7.1 1.951-9.083 1.457l1.748-7.01c1.983.494 8.367 1.416 7.335 5.553z"/></svg>Practical Quantum Safe Bitcoin</h1><a class="by" href="https://espressosys.com" target="_blank" rel="noopener" aria-label="Built by Espresso Systems"><span>Built by</span><svg viewBox="44 52 1112 364" fill="currentColor" aria-hidden="true"><path d="M543.5,60.6v17.2h-63.4v41.4h60.6v17.2h-60.6v43h63.4v17.2h-82.2v-136H543.5z"/><path d="M565.6,190.2c-6.7-5.6-10.4-13.1-10.9-22.6h18.4c0.5,4.7,2.5,8.4,5.9,11.2c3.4,2.8,7.5,4.2,12.3,4.2c4.9,0,8.7-1.1,11.4-3.2c2.7-2.1,4-4.7,4-7.8c0-3.9-1.6-6.8-4.8-8.7c-3.2-1.9-8.2-3.9-15-5.9c-6.3-1.9-11.4-3.8-15.5-5.7c-4.1-1.9-7.5-4.8-10.4-8.5c-2.9-3.7-4.3-8.7-4.3-14.8c0-4.7,1.3-9.1,3.8-13.3c2.5-4.2,6.2-7.6,11.1-10.2c4.9-2.6,10.7-3.9,17.5-3.9c9.6,0,17.5,2.6,23.6,7.8c6.1,5.2,9.7,12.5,10.6,21.8h-18.4c-0.7-4.4-2.4-7.8-5.1-10.3c-2.7-2.5-6.3-3.7-10.7-3.7c-4,0-7.3,1.1-10,3.2c-2.7,2.1-4,5-4,8.6c0,3.7,1.6,6.5,4.7,8.4c3.1,1.9,8.1,3.9,14.9,6c6.3,1.7,11.5,3.6,15.6,5.5c4.1,1.9,7.6,4.8,10.5,8.6c2.9,3.8,4.3,8.8,4.3,15.1c0,5.1-1.5,9.6-4.4,13.7c-2.9,4.1-7,7.2-12.1,9.5c-5.1,2.3-10.9,3.4-17.3,3.4C580.9,198.6,572.3,195.8,565.6,190.2z"/><path d="M712.6,106.8c6.9,3.9,12.4,9.5,16.5,16.9c4.1,7.4,6.2,16.1,6.2,26.1s-2.1,18.7-6.2,26.1c-4.1,7.4-9.6,13-16.5,16.9c-6.9,3.9-14.3,5.8-22.3,5.8c-6.7,0-12.8-1.3-18.3-3.9c-5.5-2.6-10-6.4-13.3-11.3v52.4h-18.4V103h16.2l1.6,14.2c3.3-5.2,7.8-9.2,13.5-12c5.7-2.8,11.9-4.2,18.7-4.2C698.3,101,705.7,103,712.6,106.8zM702.4,178c4.5-2.5,8-6.2,10.6-11.1c2.6-4.9,3.9-10.6,3.9-17.1c0-6.5-1.3-12.2-3.9-17.1c-2.6-4.9-6.1-8.6-10.6-11.1c-4.5-2.5-9.4-3.8-14.7-3.8c-5.2,0-10.1,1.3-14.6,3.9c-4.5,2.6-8.2,6.3-10.9,11.2c-2.7,4.9-4.1,10.5-4.1,16.9c0,6.4,1.4,12,4.1,16.9c2.7,4.9,6.4,8.6,10.9,11.2c4.5,2.6,9.4,3.9,14.6,3.9C693,181.8,697.9,180.6,702.4,178z"/><path d="M748.4,137.4c0-11.3,3.2-20.2,9.6-26.7c6.4-6.5,14.8-9.7,25.2-9.7c3.3,0,6.7,0.5,10.2,1.4v16.8c-1.2-0.1-3.6-0.2-7.2-0.2c-6.3,0-11.1,1.7-14.4,5.2c-3.3,3.5-5,9.3-5,17.6v54.8h-18.4V137.4z"/><path d="M889.2,157h-72.6c1.3,7.6,4.6,13.6,9.7,18.1c5.1,4.5,11.3,6.7,18.5,6.7c11.6,0,19.5-4.4,23.6-13.2h18.8c-2.8,9.1-8,16.3-15.7,21.8c-7.7,5.5-16.6,8.2-26.7,8.2c-8.9,0-17-2.1-24.2-6.2c-7.2-4.1-12.8-9.9-16.9-17.3c-4.1-7.4-6.1-15.8-6.1-25.3c0-9.5,2-17.9,6-25.3s9.6-13.2,16.8-17.3c7.2-4.1,15.3-6.2,24.4-6.2c8.1,0,15.6,2.1,22.5,6.4c6.9,4.3,12.3,10.1,16.3,17.6c4,7.5,6,15.7,6,24.8C889.6,152.8,889.4,155.2,889.2,157zM826.5,124.3c-5,4.3-8.2,10.2-9.7,17.5h53.8c-0.7-6.5-3.4-12.2-8.2-16.9c-4.8-4.7-10.7-7.1-17.6-7.1C837.6,117.8,831.5,120,826.5,124.3z"/><path d="M908.7,190.2c-6.7-5.6-10.4-13.1-10.9-22.6h18.4c0.5,4.7,2.5,8.4,5.9,11.2c3.4,2.8,7.5,4.2,12.3,4.2c4.9,0,8.7-1.1,11.4-3.2c2.7-2.1,4-4.7,4-7.8c0-3.9-1.6-6.8-4.8-8.7c-3.2-1.9-8.2-3.9-15-5.9c-6.3-1.9-11.4-3.8-15.5-5.7c-4.1-1.9-7.5-4.8-10.4-8.5c-2.9-3.7-4.3-8.7-4.3-14.8c0-4.7,1.3-9.1,3.8-13.3c2.5-4.2,6.2-7.6,11.1-10.2c4.9-2.6,10.7-3.9,17.5-3.9c9.6,0,17.5,2.6,23.6,7.8c6.1,5.2,9.7,12.5,10.6,21.8H948c-0.7-4.4-2.4-7.8-5.1-10.3c-2.7-2.5-6.3-3.7-10.7-3.7c-4,0-7.3,1.1-10,3.2c-2.7,2.1-4,5-4,8.6c0,3.7,1.6,6.5,4.7,8.4c3.1,1.9,8.1,3.9,14.9,6c6.3,1.7,11.5,3.6,15.6,5.5c4.1,1.9,7.6,4.8,10.5,8.6c2.9,3.8,4.3,8.8,4.3,15.1c0,5.1-1.5,9.6-4.4,13.7c-2.9,4.1-7,7.2-12.1,9.5c-5.1,2.3-10.9,3.4-17.3,3.4C924,198.6,915.4,195.8,908.7,190.2z"/><path d="M988.3,190.2c-6.7-5.6-10.4-13.1-10.9-22.6h18.4c0.5,4.7,2.5,8.4,5.9,11.2c3.4,2.8,7.5,4.2,12.3,4.2c4.9,0,8.7-1.1,11.4-3.2c2.7-2.1,4-4.7,4-7.8c0-3.9-1.6-6.8-4.8-8.7c-3.2-1.9-8.2-3.9-15-5.9c-6.3-1.9-11.4-3.8-15.5-5.7c-4.1-1.9-7.5-4.8-10.4-8.5c-2.9-3.7-4.3-8.7-4.3-14.8c0-4.7,1.3-9.1,3.8-13.3c2.5-4.2,6.2-7.6,11.1-10.2c4.9-2.6,10.7-3.9,17.5-3.9c9.6,0,17.5,2.6,23.6,7.8c6.1,5.2,9.7,12.5,10.6,21.8h-18.4c-0.7-4.4-2.4-7.8-5.1-10.3c-2.7-2.5-6.3-3.7-10.7-3.7c-4,0-7.3,1.1-10,3.2c-2.7,2.1-4,5-4,8.6c0,3.7,1.6,6.5,4.7,8.4c3.1,1.9,8.1,3.9,14.9,6c6.3,1.7,11.5,3.6,15.6,5.5c4.1,1.9,7.6,4.8,10.5,8.6c2.9,3.8,4.3,8.8,4.3,15.1c0,5.1-1.5,9.6-4.4,13.7c-2.9,4.1-7,7.2-12.1,9.5c-5.1,2.3-10.9,3.4-17.3,3.4C1003.6,198.6,995,195.8,988.3,190.2z"/><path d="M1078.7,192.1c-7.4-4.3-13.2-10.2-17.4-17.6s-6.3-15.6-6.3-24.7c0-9.1,2.1-17.3,6.3-24.7s10-13.3,17.4-17.6c7.4-4.3,15.6-6.5,24.7-6.5c9.1,0,17.3,2.2,24.7,6.5c7.4,4.3,13.2,10.2,17.4,17.6s6.3,15.6,6.3,24.7c0,9.1-2.1,17.3-6.3,24.7s-10,13.3-17.4,17.6c-7.4,4.3-15.6,6.5-24.7,6.5C1094.4,198.6,1086.1,196.5,1078.7,192.1zM1118.8,177.7c4.5-2.7,8.1-6.5,10.7-11.4c2.6-4.9,3.9-10.4,3.9-16.5c0-6.1-1.3-11.6-3.9-16.5c-2.6-4.9-6.2-8.7-10.7-11.4c-4.5-2.7-9.7-4.1-15.4-4.1c-5.7,0-10.9,1.4-15.4,4.1c-4.5,2.7-8.1,6.5-10.7,11.4c-2.6,4.9-3.9,10.4-3.9,16.5c0,6.1,1.3,11.6,3.9,16.5c2.6,4.9,6.2,8.7,10.7,11.4c4.5,2.7,9.7,4.1,15.4,4.1C1109.2,181.8,1114.3,180.5,1118.8,177.7z"/><path d="M477.9,368.4c-7.5-4.1-13.1-9.5-17-16.2c-3.9-6.7-5.9-13.7-6.2-21h19.4c0.9,8.5,4.1,15,9.5,19.5c5.4,4.5,12.4,6.7,21.1,6.7c8.3,0,14.8-1.8,19.6-5.5c4.8-3.7,7.2-8.5,7.2-14.5c0-4.4-1.4-8.1-4.2-11.1s-6.3-5.4-10.5-7.3c-4.2-1.9-10-4.1-17.3-6.6c-9.3-3.2-16.8-6.2-22.4-8.9c-5.6-2.7-10.4-6.6-14.4-11.7c-4-5.1-6-11.5-6-19.4c0-7.5,1.9-14.1,5.8-19.8c3.9-5.7,9.2-10.2,16.1-13.3c6.9-3.1,14.6-4.7,23.3-4.7c9.6,0,17.9,2.1,24.8,6.2c6.9,4.1,12.2,9.5,15.9,16.1c3.7,6.6,5.7,13.6,6.1,21.1h-19.4c-0.5-7.9-3.3-14.2-8.3-19c-5-4.8-11.4-7.2-19.1-7.2c-8,0-14.4,1.9-19.1,5.8c-4.7,3.9-7.1,8.8-7.1,14.8c0,4.3,1.4,7.8,4.1,10.7c2.7,2.9,6.1,5.2,10.1,6.9c4,1.7,9.6,3.8,16.8,6.2c9.3,3.1,16.9,6,22.7,8.8c5.8,2.8,10.8,6.8,14.9,12.1c4.1,5.3,6.2,12,6.2,20.3c0,7.2-1.9,13.6-5.8,19.3c-3.9,5.7-9.3,10.1-16.2,13.2c-6.9,3.1-14.9,4.7-23.8,4.7C494.3,374.6,485.4,372.6,477.9,368.4z"/><path d="M626.9,279h19.6l-52,132.8h-19.8l16.4-40.4L555.3,279h20.4l21.8,59.2c1.7,4.7,2.9,9.1,3.6,13.4h0.4c0.7-4.3,1.9-8.7,3.6-13.4L626.9,279z"/><path d="M659.5,366.2c-6.7-5.6-10.4-13.1-10.9-22.6H667c0.5,4.7,2.5,8.4,5.9,11.2c3.4,2.8,7.5,4.2,12.3,4.2c4.9,0,8.7-1.1,11.4-3.2c2.7-2.1,4-4.7,4-7.8c0-3.9-1.6-6.8-4.8-8.7c-3.2-1.9-8.2-3.9-15-5.9c-6.3-1.9-11.4-3.8-15.5-5.7c-4.1-1.9-7.5-4.8-10.4-8.5c-2.9-3.7-4.3-8.7-4.3-14.8c0-4.7,1.3-9.1,3.8-13.3c2.5-4.2,6.2-7.6,11.1-10.2c4.9-2.6,10.7-3.9,17.5-3.9c9.6,0,17.5,2.6,23.6,7.8c6.1,5.2,9.7,12.5,10.6,21.8h-18.4c-0.7-4.4-2.4-7.8-5.1-10.3c-2.7-2.5-6.3-3.7-10.7-3.7c-4,0-7.3,1.1-10,3.2c-2.7,2.1-4,5-4,8.6c0,3.7,1.6,6.5,4.7,8.4c3.1,1.9,8.1,3.9,14.9,6c6.3,1.7,11.5,3.6,15.6,5.5c4.1,1.9,7.6,4.8,10.5,8.6c2.9,3.8,4.3,8.8,4.3,15.1c0,5.1-1.5,9.6-4.4,13.7c-2.9,4.1-7,7.2-12.1,9.5c-5.1,2.3-10.9,3.4-17.3,3.4C674.8,374.6,666.2,371.8,659.5,366.2z"/><path d="M778.9,294.6h-27.2v45.6c0,6.4,1.5,10.8,4.5,13.3c3,2.5,7.8,3.7,14.3,3.7l7-0.2v15.4c-3.9,0.9-7.9,1.4-12,1.4c-9.3,0-17-2.8-23.1-8.4c-6.1-5.6-9.1-13.3-9.1-23l-0.2-94.8h18.6V279h27.2V294.6z"/><path d="M874.4,333h-72.6c1.3,7.6,4.6,13.6,9.7,18.1c5.1,4.5,11.3,6.7,18.5,6.7c11.6,0,19.5-4.4,23.6-13.2h18.8c-2.8,9.1-8,16.3-15.7,21.8c-7.7,5.5-16.6,8.2-26.7,8.2c-8.9,0-17-2.1-24.2-6.2c-7.2-4.1-12.8-9.9-16.9-17.3c-4.1-7.4-6.1-15.8-6.1-25.3c0-9.5,2-17.9,6-25.3c4-7.4,9.6-13.2,16.8-17.3c7.2-4.1,15.3-6.2,24.4-6.2c8.1,0,15.6,2.1,22.5,6.4c6.9,4.3,12.3,10.1,16.3,17.6c4,7.5,6,15.7,6,24.8C874.8,328.8,874.7,331.2,874.4,333zM811.7,300.3c-5,4.3-8.2,10.2-9.7,17.5h53.8c-0.7-6.5-3.4-12.2-8.2-16.9c-4.8-4.7-10.7-7.1-17.6-7.1C822.8,293.8,816.7,296,811.7,300.3z"/><path d="M887.6,317.2c0-7.7,1.6-14.7,4.7-20.8c3.1-6.1,7.6-10.9,13.4-14.3c5.8-3.4,12.6-5.1,20.3-5.1c5.7,0,10.8,1,15.1,3.1c4.3,2.1,7.8,4.4,10.4,7.1c2.6,2.7,4.2,4.9,4.7,6.8h0.4c0.5-1.9,2.1-4.1,4.7-6.8c2.6-2.7,6.1-5,10.4-7.1c4.3-2.1,9.4-3.1,15.1-3.1c7.7,0,14.5,1.7,20.3,5.1s10.3,8.2,13.4,14.3c3.1,6.1,4.7,13.1,4.7,20.8v55.4h-18.4v-54c0-7.7-1.7-13.7-5.2-18c-3.5-4.3-8.6-6.4-15.4-6.4c-6.8,0-11.9,2.2-15.4,6.5c-3.5,4.3-5.2,10.4-5.2,18.3v53.8h-18.4V319c0-7.9-1.7-14-5.2-18.3c-3.5-4.3-8.6-6.5-15.4-6.5s-11.9,2.1-15.4,6.4c-3.5,4.3-5.2,10.3-5.2,18v54h-18.4V317.2z"/><path d="M1049.8,366.2c-6.7-5.6-10.4-13.1-10.9-22.6h18.4c0.5,4.7,2.5,8.4,5.9,11.2c3.4,2.8,7.5,4.2,12.3,4.2c4.9,0,8.7-1.1,11.4-3.2c2.7-2.1,4-4.7,4-7.8c0-3.9-1.6-6.8-4.8-8.7c-3.2-1.9-8.2-3.9-15-5.9c-6.3-1.9-11.4-3.8-15.5-5.7c-4.1-1.9-7.5-4.8-10.4-8.5c-2.9-3.7-4.3-8.7-4.3-14.8c0-4.7,1.3-9.1,3.8-13.3c2.5-4.2,6.2-7.6,11.1-10.2c4.9-2.6,10.7-3.9,17.5-3.9c9.6,0,17.5,2.6,23.6,7.8c6.1,5.2,9.7,12.5,10.6,21.8h-18.4c-0.7-4.4-2.4-7.8-5.1-10.3c-2.7-2.5-6.3-3.7-10.7-3.7c-4,0-7.3,1.1-10,3.2c-2.7,2.1-4,5-4,8.6c0,3.7,1.6,6.5,4.7,8.4c3.1,1.9,8.1,3.9,14.9,6c6.3,1.7,11.5,3.6,15.6,5.5c4.1,1.9,7.6,4.8,10.5,8.6c2.9,3.8,4.3,8.8,4.3,15.1c0,5.1-1.5,9.6-4.4,13.7c-2.9,4.1-7,7.2-12.1,9.5c-5.1,2.3-10.9,3.4-17.3,3.4C1065.1,374.6,1056.5,371.8,1049.8,366.2z"/><path d="M251.4,157.2c3.8,0,7.4,0.4,11,1V65.1h-22v93.1C243.9,157.5,247.6,157.2,251.4,157.2z"/><path d="M218.4,167.2l-89.8-92.1l-18.4,18.4l92.1,89.8C206.7,176.9,212.1,171.5,218.4,167.2z"/><path d="M202.2,183.6L73.1,127.2l-10.7,25.9l131.1,51.4C195.1,196.9,198.1,189.8,202.2,183.6z"/><path d="M308.7,202.3l51.9-22.7l-6.1-14.8l-52.7,20.7C304.9,190.6,307.2,196.3,308.7,202.3z"/><path d="M283.3,166.6l28.9-71l-18.5-7.7l-29.8,70.6C270.9,160,277.4,162.8,283.3,166.6z"/><path d="M299.4,182l44.8-46l-12.7-12.7l-46,44.8C290.9,171.9,295.6,176.6,299.4,182z"/><path d="M239.6,158.4l-42-103.2l-22.2,9.2L218.8,167C225,162.9,232,159.9,239.6,158.4z"/><path d="M251.4,275.2c-3.8,0-7.4-0.4-11-1v93.3h22v-93.3C258.8,274.8,255.1,275.2,251.4,275.2z"/><path d="M263.9,273.8l29.9,70.8l18.5-7.7l-28.9-71.2C277.4,269.6,270.9,272.3,263.9,273.8z"/><path d="M285.5,264.3l46.1,44.9l12.7-12.7l-44.9-46.1C295.6,255.7,290.9,260.4,285.5,264.3z"/><path d="M193.5,227.9L62.3,279.3L73,305.2l129.2-56.4C198.1,242.5,195.1,235.5,193.5,227.9z"/><path d="M218.8,265.4l-43.4,102.9l22.2,9.2L239.6,274C232,272.5,225,269.5,218.8,265.4z"/><path d="M202.4,249.1L110.1,339l18.4,18.4l89.9-92.3C212.1,260.9,206.7,255.4,202.4,249.1z"/><path d="M363.7,223.2L48.2,231.1L48.2,201.1L363.7,209.2Z"/></svg></a></div>
    <p>Spend Bitcoin from your own hardware, quantum safe!</p>
    <p class="caution">Note: This software is experimental and should not be used for large transfers. Secrets are stored in plaintext in this demo.</p></div>
</header>

<div class="viewbar">
<div class="views" role="tablist" aria-label="View">
  <button role="tab" id="v_build" aria-selected="true" aria-controls="v_build_panel">Send PQSB</button>
  <button role="tab" id="v_explore" aria-selected="false" aria-controls="explorer">Explorer</button>
  <button role="tab" id="v_learn" aria-selected="false" aria-controls="learn">How it works</button>
</div>
  <button class="quiet" id="ex_reload" type="button">Refresh</button>
</div>
<span id="v_build_panel" hidden></span>

<section id="explorer" role="tabpanel" aria-labelledby="v_explore">
  <div class="exbar">
    <div class="exlinks" id="ex_vault"></div></div>
  <iframe id="ex_frame" title="PQSB explorer" allow="clipboard-write" sandbox="allow-scripts allow-popups allow-popups-to-escape-sandbox"></iframe>
</section>

<section id="learn" role="tabpanel" aria-labelledby="v_learn">
  <iframe id="lr_frame" sandbox="allow-scripts" title="How a PQSB lock works"></iframe>
</section>

<section class="card" aria-labelledby="h_vaults">
  <div class="vhead"><h2 id="h_vaults">Vaults</h2><button onclick="post('/api/vault', {new: true})">New vault</button></div>
  <p class="note">Each payment requires a new set of secrets to maintain maximum security. Generate a new vault for each new transaction.</p>
  <div class="vtools">
    <div class="fwrap">
      <button type="button" class="quiet fbtn" id="fbtn" aria-haspopup="true" aria-expanded="false" aria-controls="fmenu"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="M2.5 3h11l-4.25 5v4.5l-2.5-1.25V8z" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/></svg><span id="flabel">Filter</span></button>
      <div class="fmenu hidden" id="fmenu" role="menu" aria-label="Show vaults that are">
        <button type="button" class="fitem" role="menuitemcheckbox" data-status="secrets set up" aria-checked="true"><span class="box"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3.5 8.5l3 3 6-7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg></span>Secrets set up</button>
        <button type="button" class="fitem" role="menuitemcheckbox" data-status="funded" aria-checked="true"><span class="box"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3.5 8.5l3 3 6-7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg></span>Funded</button>
        <button type="button" class="fitem" role="menuitemcheckbox" data-status="spend built" aria-checked="true"><span class="box"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3.5 8.5l3 3 6-7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg></span>Spend built</button>
        <button type="button" class="fitem" role="menuitemcheckbox" data-status="spent" aria-checked="true"><span class="box"><svg viewBox="0 0 16 16" aria-hidden="true"><path d="M3.5 8.5l3 3 6-7" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg></span>Spent</button>
        <div class="fsep" role="separator"></div>
        <button type="button" class="fitem reset" role="menuitem" id="fall">Show all</button>
      </div>
    </div>
    <span class="mute" id="vcount"></span>
  </div>
  <div class="vlist" id="vlist"></div>
  <div class="vmore hidden" id="vmore"><label class="vh">More vaults<select id="vsel" onchange="openVault(this.value)"></select></label></div>
  <details class="inner" style="margin-top:12px"><summary>Vaults folder</summary>
    <label>Vaults folder: each vault is a folder inside it<input id="home" class="code" onchange="post('/api/settings', settingsBody({home: v('home')}))" spellcheck="false"></label>
  </details>
</section>

<section class="card" aria-labelledby="h_lock">
  <div class="vhead"><h2 id="h_lock"><span id="vname"></span></h2><span class="vpath" id="vpath"></span></div>
  <p class="warn hidden" id="problem" role="alert"></p>
  <fieldset class="modes" id="modeset"><legend>Mode</legend>
    <label class="mode"><input type="radio" name="mode" value="segwit" onchange="modeChanged()">
      <b>SegWit PQSB</b><span>Sent to the mempool. Any wallet pays it and any node relays the spend. 64 to 95 bits.</span></label>
    <label class="mode"><input type="radio" name="mode" value="legacy" onchange="modeChanged()">
      <b>Legacy PQSB</b><span>Sent to a miner. Both transactions are nonstandard. 92 to 140 bits.</span></label>
  </fieldset>
  <div class="netrow">
  <div class="net" role="radiogroup" aria-label="Network">
    <label><input type="radio" name="network" value="main" onchange="netChanged()"><span>Mainnet</span></label>
    <label><input type="radio" name="network" value="regtest" onchange="netChanged()"><span>Regtest</span></label>
  </div>
  <span class="mute hidden" id="fixed"></span>
  </div>
  <div class="reg hidden" id="reg_box">
    <p>Regtest is a private test network with play coins. Start the regtest node below for a wallet that pays and mines
      for you.</p>
    <div class="grid"><label class="wide">Bitcoin Core folder, which holds bitcoind<input id="bitcoin_bin" class="code" placeholder="…/bitcoin-28.1/bin" onchange="save()" spellcheck="false"><span class="mute">Kept for the next run.</span></label></div>
    <div class="nodebar">
      <span><span class="dot" id="node_dot"></span><span id="node_text">Regtest node: not running. Start it for a wallet of play coins that pays and mines for you.</span></span>
      <div class="row"><button id="b_node" onclick="post('/api/node', {start: true})">Start regtest node</button>
        <button class="quiet hidden" id="b_node_stop" onclick="post('/api/node', {stop: true})">Stop node</button></div>
    </div>
  </div>
  <p class="note hidden" id="slip">Legacy transactions skip the mempool: submit them to a miner that takes nonstandard transactions, such as
    <a href="https://slipstream.mara.com/" target="_blank" rel="noopener">MARA Slipstream</a>.</p>
  <div class="grid picks">
    <label>Security level<select id="level" onchange="save()"></select></label>
    <label>Hardware, for the time to sign<select id="hardware" onchange="save()"></select></label>
    <p class="estline wide" id="est_short" aria-live="polite"></p>
    <p class="note wide hidden" id="lowlvl">Levels under 80 bits suit a first try. For real value, choose 80 bits or more.</p>
    <p class="note wide hidden" id="earlier">This vault holds SegWit PQSB's earlier lock, with pins. It is funded and spent as before,
      and the times shown are that lock's. A new vault gets the lock with tags, which takes fewer tries to sign.</p>
  </div>
</section>

<div class="workspace">
<section class="card work" aria-label="Steps">
  <div class="steptabs" role="tablist" aria-label="Steps">
    <button role="tab" class="steptab" id="tb1" aria-controls="st1" onclick="showStep(1)"><span class="mark" id="m1">1</span><span class="tl"><b>Setup secrets</b><small id="t1"></small></span></button>
    <button role="tab" class="steptab" id="tb2" aria-controls="st2" onclick="showStep(2)"><span class="mark" id="m2">2</span><span class="tl"><b>Fund PQSB vault</b><small id="t2"></small></span></button>
    <button role="tab" class="steptab" id="tb3" aria-controls="st3" onclick="showStep(3)"><span class="mark" id="m3">3</span><span class="tl"><b>Spend PQSB</b><small id="t3"></small></span></button>
  </div>
<section class="panel" id="st1" role="tabpanel" aria-labelledby="tb1">
  <div class="body">
    <h2 class="paneltitle">Setup secrets</h2>
    <p class="mute">LOCK.json holds the secrets. Back up the folder before you fund the vault: without it the coins cannot be
      spent. Never share it; this page never reads it.</p>
    <div class="row"><button id="b_new" onclick="post('/api/new')">Set up secrets</button><span id="s_new" class="mute"></span></div>
  </div>
</section>

<section class="panel" id="st2" role="tabpanel" aria-labelledby="tb2">
  <div class="body">
    <h2 class="paneltitle">Fund PQSB vault</h2>
    <p class="callout hidden" id="awaits" role="status"></p>
    <p class="warn hidden" id="used" role="alert">This vault's lock has its spend already, and a vault is spent once: do not pay it again. Its spend is in step 3. Start a new vault for another payment.</p>
    <div class="nodepay hidden" id="nodepay">
      <p>Fund it from the regtest node's wallet: one click pays the vault, mines the payment and records it as the vault's
        funding.</p>
      <div class="row"><label>Amount, sats<input id="node_sats" inputmode="numeric" value="100000"></label>
        <button onclick="post('/api/node/pay', {sats: v('node_sats'), fee_rate: v('fund_rate') || 2}, {sats: 'node_sats'})">Pay from the regtest wallet</button></div>
    </div>
    <p class="callout hidden" id="reg_hint"></p>
    <div id="fund_segwit">
      <p class="mute" id="sw_first">Set up the vault's secrets in step 1 first: its address then shows here.</p>
      <div id="addr_box" class="hidden">
       <div id="sw_manual">
        <p class="mute">This is the address of your PQSB vault, fund it to make your bitcoin quantum safe.</p>
        <div class="address" id="address"></div>
        <div class="row"><button class="quiet" onclick="copy('address')">Copy address</button></div>
       <div class="mainonly">
        <p class="mute" id="sw_amount" style="margin-top: 10px"></p>
        <h3>Once you've paid it, enter your payment's txid</h3>
        <label>Your payment's txid, from your wallet<input id="sw_txid" class="code" spellcheck="false"></label>
        <div class="row"><button onclick="pay('sw', true)">Find my payment</button>
          <span class="mute">Asks mempool.space for the payment, which sends it the txid.</span></div>
        <details class="inner" id="sw_paste"><summary>Or paste the payment's raw transaction yourself</summary>
          <label>Your payment's raw transaction, hex, from your wallet or an explorer<textarea id="sw_hex" spellcheck="false"></textarea></label>
          <div class="row"><button class="quiet" onclick="pay('sw', false)">Use this transaction</button>
            <span class="mute">Nothing is sent to mempool.space.</span></div>
        </details>
       </div>
       </div>
        <p class="callout ok hidden" id="outpoint"></p>
        <div class="row hidden" id="sw_next"><button onclick="goSpend()">Go on to the spend</button></div>
      </div>
    </div>
    <div id="fund_legacy">
     <div id="lg_manual">
      <p class="mute">A wallet cannot pay the vault's 10 kB script, so pay this vault's deposit address instead. The page then
        moves that coin into the vault.</p>
      <p class="mute" id="lg_two" style="margin-top: 8px"></p>
      <div class="row"><button id="b_dep" onclick="post('/api/deposit')">Show my deposit address</button></div>
      <div id="dep_box" class="hidden">
        <div class="address" id="deposit"></div>
        <div class="row"><button class="quiet" onclick="copy('deposit')">Copy address</button>
          <span class="mute">One payment, for this vault only. Back up DEPOSIT.key.json with the folder.</span></div>
        <h3>Once you've paid it, enter your payment's txid</h3>
        <div class="grid"><label>Your payment's txid, from your wallet<input id="paid_txid" class="code" spellcheck="false"></label>
          <label>Fee for the funding, sat/vB<input id="fund_rate" inputmode="decimal" value="2" oninput="fees()"></label></div>
        <p class="mute" id="fund_fee"></p>
        <div class="row"><button onclick="pay('lg', true)">Find my payment and build the funding transaction</button>
          <span class="mute">Asks mempool.space for the payment, which sends it the txid.</span></div>
        <details class="inner" id="lg_paste"><summary>Or paste the payment's raw transaction yourself</summary>
          <label>Your payment's raw transaction, hex, from your wallet or an explorer<textarea id="paid_hex" spellcheck="false"></textarea></label>
          <div class="row"><button class="quiet" onclick="pay('lg', false)">Build the funding transaction</button>
            <span class="mute">Nothing is sent to mempool.space.</span></div>
        </details>
      </div>
      <details class="inner"><summary>Advanced: fund from a coin of yours directly</summary>
        <div class="grid">
          <label>Coin that pays, TXID:OUTPUT<input id="coin" class="code" spellcheck="false"></label>
          <label>That coin's amount, sats<input id="coin_sats" inputmode="numeric"></label>
          <label>Amount for the vault, sats<input id="value" inputmode="numeric"></label>
          <label>Fee, sats<input id="fund_fee_sats" inputmode="numeric"></label>
          <label class="wide">Change address<input id="change" class="code" spellcheck="false"></label>
        </div>
        <div class="row tabs" role="tablist"><button class="quiet" role="tab" id="tw" aria-selected="true" onclick="tab('w')">Sign with my wallet</button>
          <button class="quiet" role="tab" id="tk" aria-selected="false" onclick="tab('k')">Sign with a key file</button></div>
        <div id="tab_w" class="body"><p class="mute">Makes an unsigned transaction. Sign it in your wallet, then paste the signed hex.</p>
          <button onclick="fundtx(false)">Make the unsigned transaction</button>
          <div id="unsigned_box" class="hidden"><pre id="unsigned"></pre><div class="row"><button class="quiet" onclick="copy('unsigned')">Copy</button></div></div>
          <label>Signed funding transaction, hex<textarea id="signed" spellcheck="false"></textarea></label>
          <button onclick="post('/api/funding', {hex: v('signed')}, {hex: 'signed'})">Use this signed transaction</button></div>
        <div id="tab_k" class="body hidden"><label>Key file, path<input id="key_path" class="code" spellcheck="false"></label>
          <label>The transaction that paid the coin, hex<textarea id="prev_hex" spellcheck="false"></textarea></label>
          <button onclick="fundtx(true)">Make and sign the funding transaction</button></div>
      </details>
     </div>
      <div id="funding_box" class="hidden"><p class="callout ok" id="funding_done"></p>
        <pre id="funding"></pre><div class="row"><button class="quiet" onclick="copy('funding')">Copy hex</button>
          <button onclick="goSpend()">Go on to the spend</button></div></div>
    </div>
    <div class="callout hidden" id="fund_wait"><span id="fund_wait_text"></span>
      <div class="row"><button class="quiet" id="b_recheck" onclick="goSpend()">Check again</button>
        <button class="quiet" onclick="showStep(3)">Go on anyway</button></div></div>
    <p class="mute hidden" id="fund_check_note">Go on to the spend first asks mempool.space whether the funding is mined, which
      sends it the funding's txid.</p>
  </div>
</section>

<section class="panel" id="st3" role="tabpanel" aria-labelledby="tb3">
  <div class="body">
    <h2 class="paneltitle">Spend PQSB</h2>
    <p class="mute" id="spend_note"></p>
    <p class="callout hidden" id="fund_first"></p>
    <h3>Pay to</h3>
    <div id="rcpts" class="rcpts"></div>
    <span class="mute hidden" id="to_note">An address of the regtest wallet, filled in for you. Change it to pay elsewhere.</span>
    <div class="row segonly"><button class="quiet" type="button" id="b_add" onclick="addRow()">Add an address</button>
      <span class="mute">A spend can pay several addresses, each an amount.</span></div>
    <p class="note legonly">Legacy PQSB pays one address: its solver has room for one output only, so a Legacy spend cannot
      split a payment or send change.</p>
    <fieldset class="rest segonly" id="restset"><legend>The rest, after these amounts and the fee</legend>
      <label><input type="radio" name="rest" value="row" checked onchange="restChanged()"><span>goes to the address whose amount is left empty</span></label>
      <label><input type="radio" name="rest" value="change" onchange="restChanged()"><span>goes to a new vault, as change</span></label>
    </fieldset>
    <p class="note hidden" id="change_note">The vault is spent whole, so the change goes to a new vault with secrets of its own,
      never back to this one: a second spend of this vault would show more of its secrets. The new vault is made before the
      search, since its address is in the spend, and this spend is its funding. Spending the change later takes a spend of
      its own, about the same size as this one.</p>
    <div class="grid"><label>Fee, sat/vB<input id="spend_rate" inputmode="decimal" value="2" oninput="fees()"></label></div>
    <p class="mute" id="spend_fee"></p>
    <div class="row"><button id="b_spend" onclick="spendNow()">Search and build the spend</button></div>
    <div id="spend_box" class="hidden"><p class="callout ok" id="spend_done"></p>
      <p class="callout hidden" id="change_box"><span id="change_text"></span>
        <span class="row"><button class="quiet" id="b_change" type="button">Open the change vault</button></span></p>
      <pre id="spend"></pre><div class="row"><button class="quiet" onclick="copy('spend')">Copy hex</button>
        <button class="hidden" id="b_mine_spend" onclick="post('/api/node/mine', {what: 'spend'})">Send it to the regtest node and mine it</button>
        <button class="hidden" id="b_spend_check" onclick="spendCheck()">Check that it is mined</button>
        <button class="quiet" id="b_next" onclick="post('/api/vault', {new: true})">Start the next vault</button></div>
      <p class="callout hidden" id="spend_wait" aria-live="polite"></p>
      <p class="mute hidden" id="spend_check_note">The check asks mempool.space, which sends it the spend's txid.</p></div>
  </div>
</section>
</section>

<section class="card out" id="outcard" aria-labelledby="h_out">
  <div class="jobline"><h2 id="h_out">Output</h2><span id="job" class="mute">Nothing running.</span></div>
  <pre class="log" id="log">The commands this page runs, and what they print, show here.</pre>
</section>
</div>

<section class="card" id="timecard" aria-labelledby="h_time">
  <h2 id="h_time">Time to sign</h2>
  <p class="callout" id="luck">These times are averages, not guarantees. The search is a matter of luck: a single spend can
    finish much sooner or take much longer than the time shown. About half finish within 70% of it, and about one in
    twenty take three times as long or more.</p>
  <div class="tablewrap"><table id="table"></table></div>
  <p class="note">Pick a row for the level and a column for the hardware. <span id="machine"></span></p>
  <div class="row"><button class="quiet" onclick="post('/api/measure')">Measure this machine</button>
    <span class="mute">Runs the search the spend will use for about 10 seconds, then gives this machine's times from the rate it measured.</span></div>
</section>


</main>
<script>
const T = '__TOKEN__', EXK = '__EXPLORER_KEY__', LRK = '__EXPLAINER_KEY__';
const v = id => document.getElementById(id).value.trim();
const el = id => document.getElementById(id);
const esc = s => String(s).replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const CHECK = '<svg width="16" height="16" viewBox="0 0 16 16" aria-hidden="true"><path d="M3.5 8.5l3 3 6-7" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>';
let S = null;
function showErr(m) { el('err_text').textContent = m; el('err').classList.remove('hidden'); }
function hideErr() { el('err').classList.add('hidden'); }
function clearFieldErrs() {
  document.querySelectorAll('.fielderr').forEach(x => x.remove());
  document.querySelectorAll('[aria-invalid]').forEach(x => x.removeAttribute('aria-invalid'));
}
function fieldErr(id, m) {             // what to fix, under the field it is about, with the field in view
  clearFieldErrs(); hideErr();
  const box = el(id), d = box.closest('details'); if (d) d.open = true;
  const note = document.createElement('span'); note.className = 'fielderr'; note.setAttribute('role', 'alert'); note.textContent = m;
  (box.closest('label') || box.parentElement).appendChild(note); box.setAttribute('aria-invalid', 'true');
  box.addEventListener('input', clearFieldErrs, {once: true});
  box.focus({preventScroll: true});
  box.scrollIntoView({block: 'center', behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth'});
}
async function call(url, body) {
  if (body !== undefined && !S) throw new Error('Wait for the vault to finish loading.');
  const r = await fetch(url, {method: body === undefined ? 'GET' : 'POST', headers: {'X-Token': T, 'Content-Type': 'application/json'},
                              body: body === undefined ? undefined : JSON.stringify({expected_folder: S?.settings.folder, ...body})});
  const j = await r.json(); if (!r.ok) { const e = new Error(j.error || r.status); e.field = j.field; e.confirm = j.confirm; e.value = j.value === undefined ? true : j.value; throw e; } return j;
}
// fields: which box of the page each of the call's fields is, so that what to fix shows at that box
async function post(url, body, fields) {
  body = {expected_folder: S?.settings.folder, ...body};  // preserve the selection through confirmation retries
  try { const j = await call(url, body || {}); hideErr(); clearFieldErrs(); refresh(); if (JOBS.includes(url)) toOutput(); return j; }
  catch (e) {
    // something to agree to first (a fee that looks like a slip, a funding not known to be mined): asked, then sent again
    // The answer carries what was asked about (e.value): if that changed meanwhile, the builder asks again.
    if (e.confirm && (body || {})[e.confirm] !== e.value) { if (window.confirm(e.message)) return post(url, Object.assign({}, body, {[e.confirm]: e.value}), fields); return; }
    const id = fields && fields[e.field]; if (id) fieldErr(id, e.message); else showErr(e.message); refresh(true);
  }
}
const mode = () => (document.querySelector('input[name=mode]:checked') || {}).value || 'segwit';
const net = () => (document.querySelector('input[name=network]:checked') || {}).value || 'main';
function levelOptions(m, pick) {
  el('level').innerHTML = S.levels[m].map(b => `<option value="${b}">${b} bits</option>`).join('');
  el('level').value = S.levels[m].includes(pick) ? pick : S.default_level[m];
}
function modeChanged() { levelOptions(mode(), null); save(); }
function netChanged() { drawRows([{to: '', sats: ''}]); toSeen = null; clearFieldErrs(); save(); }   // an address of the other network pays nothing here
function settingsBody(extra) { return Object.assign({network: net(), mode: mode(), level: v('level'), hardware: v('hardware'),
                                                      bitcoin_bin: v('bitcoin_bin')}, extra || {}); }
function save() { post('/api/settings', settingsBody()); }
const MODE_NAME = {segwit: 'SegWit', legacy: 'Legacy'};
const FNAME = {'secrets set up': 'Set up', funded: 'Funded', 'spend built': 'Spend built', spent: 'Spent'};
function shown() { return [...document.querySelectorAll('.fitem[data-status][aria-checked="true"]')].map(x => x.dataset.status); }
function filterLabel() {
  const on = shown(), all = on.length === 4;
  el('flabel').textContent = all ? 'Filter' : on.length ? 'Filter: ' + on.map(x => FNAME[x]).join(', ') : 'Filter: none';
  el('fbtn').classList.toggle('on', !all);
}
function filterSaved() { try { localStorage.setItem('pqsb-vault-filter-2', JSON.stringify(shown())); } catch (e) {} filterLabel(); drawn.vk = null; refresh(); }
try { const f = JSON.parse(localStorage.getItem('pqsb-vault-filter-2') || 'null');
  if (Array.isArray(f)) document.querySelectorAll('.fitem[data-status]').forEach(x => x.setAttribute('aria-checked', f.includes(x.dataset.status))); } catch (e) {}
filterLabel();
function menu(open) {
  el('fmenu').classList.toggle('hidden', !open); el('fbtn').setAttribute('aria-expanded', open);
  if (open) el('fmenu').querySelector('.fitem').focus();
}
el('fbtn').addEventListener('click', () => menu(el('fmenu').classList.contains('hidden')));
el('fmenu').addEventListener('click', e => {
  const b = e.target.closest('.fitem'); if (!b) return;
  if (b.id === 'fall') document.querySelectorAll('.fitem[data-status]').forEach(x => x.setAttribute('aria-checked', 'true'));
  else b.setAttribute('aria-checked', b.getAttribute('aria-checked') !== 'true');
  filterSaved();
});
el('fmenu').addEventListener('keydown', e => {
  const items = [...el('fmenu').querySelectorAll('.fitem')], i = items.indexOf(document.activeElement);
  if (e.key === 'Escape') { menu(false); el('fbtn').focus(); }
  else if (e.key === 'ArrowDown' || e.key === 'ArrowUp') { e.preventDefault(); items[(i + (e.key === 'ArrowDown' ? 1 : items.length - 1)) % items.length].focus(); }
});
document.addEventListener('click', e => { if (!e.target.closest('.fwrap')) menu(false); });
function openVault(name) { if (S && name && name !== S.vault) post('/api/vault', {name}); }
const vname = x => x.name === '.' ? '(vaults folder)' : x.name;
const vdesc = x => x.fresh ? 'New: choose its settings below, then set up its secrets' :
  !x.mode ? 'Its record cannot be read' : `${MODE_NAME[x.mode]} PQSB · ${x.level} bits${x.network ? ' · ' + (x.network === 'main' ? 'mainnet' : 'regtest') : ''}${x.lock === 'pins' || x.lock === 'plain' ? ' · earlier lock' : ''}${x.change_from ? ' · change of ' + x.change_from : ''}`;
function vaultList(s) {
  const keep = shown(), cur = s.vault, all = s.vaults;
  const kept = x => x.status === 'damaged' || keep.includes(x.status);       // a damaged vault is never filtered away
  const vis = all.filter(x => x.name === cur || kept(x)).sort((a, b) => (b.mtime || 0) - (a.mtime || 0));
  if (!all.some(x => x.name === cur)) vis.unshift({name: cur, fresh: true});
  const mine = vis.find(x => x.name === cur);
  const top = [mine, ...vis.filter(x => x !== mine)].slice(0, 3), rest = vis.filter(x => !top.includes(x));
  el('vlist').innerHTML = top.map(x => `<button type="button" class="vrow" data-vault="${esc(x.name)}" aria-current="${x.name === cur}">
    <span class="vn">${esc(vname(x))}</span><span class="vd">${esc(vdesc(x))}</span>
    <span class="vs">${x.sats != null ? esc(Number(x.sats).toLocaleString()) + ' sats' : ''}</span>
    <span class="chip ${x.fresh ? 'new' : esc(x.status.split(' ')[0])}">${x.fresh ? 'new' : esc(x.status)}</span></button>`).join('');
  el('vmore').classList.toggle('hidden', !rest.length);
  el('vsel').innerHTML = `<option value="">${rest.length} more vault${rest.length === 1 ? '' : 's'}: choose one to open it</option>` +
    rest.map(x => `<option value="${esc(x.name)}">${esc(vname(x) + ' · ' + vdesc(x) + (x.sats != null ? ' · ' + Number(x.sats).toLocaleString() + ' sats' : '') + ' · ' + x.status)}</option>`).join('');
  el('vsel').value = '';
  const hidden = all.filter(x => x.name !== cur && !kept(x)).length;
  const total = all.length + (all.some(x => x.name === cur) ? 0 : 1);          // with the new vault, not yet in the folder
  el('vcount').textContent = !all.length ? 'No vaults yet: this is your first.' :
    hidden ? `Showing ${total - hidden} of ${total} vaults` : `${total} vault${total === 1 ? '' : 's'}`;
}
el('vlist').addEventListener('click', e => { const b = e.target.closest('[data-vault]'); if (b && b.getAttribute('aria-current') !== 'true') openVault(b.dataset.vault); });
function pickLevel(b) { el('level').value = b; save(); }
function pickHardware(k) { el('hardware').value = k; save(); }
// The payment that funds the vault, by its txid: found at mempool.space, or its raw transaction pasted.
const PAY = {sw: {txid: 'sw_txid', hex: 'sw_hex', url: '/api/lock_paid', more: () => ({})},
             lg: {txid: 'paid_txid', hex: 'paid_hex', url: '/api/deposit_paid', more: () => ({fee_rate: v('fund_rate')})}};
async function pay(k, find) {
  const p = PAY[k], at = {txid: p.txid, hex: find ? p.txid : p.hex, fee_rate: 'fund_rate'};
  if (!S) return;
  const expected_folder = S.settings.folder, txid = v(p.txid);
  let hex = v(p.hex);
  if (find) { const j = await post('/api/fetch', {txid: v(p.txid)}, at); if (!j || !j.hex || S.settings.folder !== expected_folder) return; hex = j.hex; el(p.hex).value = hex; }
  post(p.url, Object.assign({expected_folder, txid, hex}, p.more()), at);
}
function fundtx(withKey) {
  const b = {coin: v('coin'), coin_sats: v('coin_sats'), value: v('value'), fee: v('fund_fee_sats'), change: v('change')};
  if (withKey) { b.key_path = v('key_path'); b.prev_hex = v('prev_hex'); }
  post('/api/fundtx', b, {coin: 'coin', coin_sats: 'coin_sats', value: 'value', fee: 'fund_fee_sats', change: 'change', key_path: 'key_path', prev_hex: 'prev_hex'});
}
function fees() {
  if (!S) return;
  const f = parseFloat(v('fund_rate')), s = parseFloat(v('spend_rate')), n = x => x.toLocaleString();
  el('fund_fee').textContent = f > 0 && S.vbytes.funding ? `About ${n(S.vbytes.funding)} vB: a fee of ${n(Math.ceil(f * S.vbytes.funding))} sats, taken from your payment.` : '';
  const vb = SIZE.vb || S.vbytes.spend, fee = Math.ceil(s * vb);          // for the addresses entered, once sized
  let text = SIZE.err ? SIZE.err : s > 0 ? `About ${n(vb)} vB: a fee of ${n(fee)} sats, taken from the vault.` : '';
  const rows = readRows(), change = changeOn(), held = S.outpoint ? Number(S.outpoint.split(' ')[1]) : null;
  if (!SIZE.err && s > 0 && held && (rows.length > 1 || change)) {       // the split of the vault's coin, as it would be
    const amounts = rows.map(r => r.sats === '' ? null : Number(r.sats.replace(/,/g, '')));
    const rest = held - fee - amounts.reduce((a, x) => a + (x > 0 ? x : 0), 0);
    if (amounts.some(x => x !== null && !(x > 0))) { /* an amount to fix: the tool says which when asked */ }
    else if (rest < 0) text += ` The amounts and the fee come to more than the vault's ${n(held)} sats.`;
    else if (change) text += ` The rest, ${n(rest)} sats, goes to a new vault, as change.`;
    else if (amounts.filter(x => x === null).length === 1) text += ` The address left empty gets the rest, ${n(rest)} sats.`;
  }
  el('spend_fee').textContent = text;
}
// The addresses the spend pays, a row each: an address and an amount, one amount left empty for the rest, unless the
// rest goes to a new vault, as change. Their ids are to_N and sats_N, the fields the tool names when one is to fix.
function readRows() { return [...el('rcpts').querySelectorAll('.rrow')].map((_, i) => ({to: v('to_' + i), sats: v('sats_' + i)})); }
const changeOn = () => !!S && S.settings.mode === 'segwit' && (document.querySelector('input[name=rest]:checked') || {}).value === 'change';
function drawRows(rows) {
  const many = rows.length > 1, ph = changeOn() ? 'sats' : (many ? 'empty: the rest' : 'empty: all of it, less the fee');
  el('rcpts').innerHTML = rows.map((r, i) => `<div class="rrow"><label>Address${many ? ' ' + (i + 1) : ''}, an address of yours or the payee's<input id="to_${i}" class="code" spellcheck="false" value="${esc(r.to)}"></label>` +
    `<label class="segonly">Amount, sats<input id="sats_${i}" inputmode="numeric" placeholder="${esc(ph)}" value="${esc(r.sats)}"></label>` +
    (many ? `<button type="button" class="quiet" data-rm="${i}" aria-label="Remove address ${i + 1}">Remove</button>` : '<span></span>') + '</div>').join('');
  el('b_add').disabled = rows.length >= 20; sized(); toNote();
}
function addRow() { const r = readRows(); r.push({to: '', sats: ''}); drawRows(r); el('to_' + (r.length - 1)).focus(); }
function restChanged() { el('change_note').classList.toggle('hidden', !changeOn()); clearFieldErrs(); drawRows(readRows()); }
el('rcpts').addEventListener('input', () => { sized(); toNote(); fees(); });
el('rcpts').addEventListener('click', e => { const b = e.target.closest('[data-rm]'); if (!b) return;
  const r = readRows(); r.splice(Number(b.dataset.rm), 1); clearFieldErrs(); drawRows(r); });
function spendNow() {
  const rows = readRows(), fields = {fee_rate: 'spend_rate', to: 'to_0'};
  rows.forEach((_, i) => { fields['to_' + i] = 'to_' + i; fields['sats_' + i] = 'sats_' + i; });
  post('/api/spend', {outputs: S.settings.mode === 'segwit' ? rows : rows.slice(0, 1).map(r => ({to: r.to})), change: changeOn(),
                      fee_rate: v('spend_rate'), expected_funding: S.explorer.funding || undefined}, fields);
}
// The spend's size depends on the addresses it pays (a P2WSH or Taproot address takes 12 vB more than P2WPKH, and each
// output past the first 31 to 43 vB): asked of the tool for the addresses entered, and again when the vault changes.
let SIZE = {key: null, vb: null, err: null}, sizeTimer = null;
function sized() { clearTimeout(sizeTimer); sizeTimer = setTimeout(sizeNow, 250); }
async function sizeNow() {
  if (!S) return;
  const tos = readRows().map(r => r.to), change = changeOn();
  const key = JSON.stringify([tos, change, S.vault, S.settings.mode, S.settings.level, S.settings.network]);
  if (key === SIZE.key) return;
  const next = {key, vb: null, err: null};
  try { next.vb = (await call('/api/spend_size', {outputs: tos.map(to => ({to})), change})).vbytes; } catch (e) { next.err = e.message; }
  if (JSON.stringify(readRows().map(r => r.to)) !== JSON.stringify(tos) || changeOn() !== change) return;   // typed on meanwhile
  SIZE = next; fees();
}
drawRows([{to: '', sats: ''}]);                              // one row to begin with, once the code it calls is defined
function tab(t) {
  el('tab_w').classList.toggle('hidden', t !== 'w'); el('tab_k').classList.toggle('hidden', t !== 'k');
  el('tw').setAttribute('aria-selected', t === 'w'); el('tk').setAttribute('aria-selected', t === 'k');
}
async function copy(id) { try { await navigator.clipboard.writeText(el(id).textContent); } catch (e) { showErr('Copy did not work here: select the text instead.'); } }
function table(t, s) {
  const head = '<thead><tr><th scope="col">Level</th><th scope="col">Expected tries</th>' + t.columns.map(c =>
    `<th scope="col" class="hw ${c.key === s.hardware ? 'pick' : ''}" tabindex="0" data-hw="${esc(c.key)}">${esc(c.label)}</th>`).join('') + '</tr></thead>';
  const rows = t.rows.map(r => `<tr tabindex="0" data-level="${esc(r.level)}" class="${r.level === s.level ? 'on' : ''}"><td>${esc(r.level)} bits</td><td class="tries">2^${r.log2_tries.toFixed(2)}</td>` +
    t.columns.map(c => `<td class="${c.key === s.hardware ? 'pick' : ''}">${esc(r.when[c.key] || '–')}</td>`).join('') + '</tr>').join('');
  el('table').innerHTML = head + '<tbody>' + rows + '</tbody>';
}
el('table').addEventListener('click', e => { const h = e.target.closest('th[data-hw]'); if (h) return pickHardware(h.dataset.hw);
  const r = e.target.closest('tr[data-level]'); if (r) pickLevel(r.dataset.level); });
el('table').addEventListener('keydown', e => { if (e.key !== 'Enter' && e.key !== ' ') return; e.preventDefault();
  const t = e.target; if (t.dataset.hw) pickHardware(t.dataset.hw); else if (t.dataset.level) pickLevel(t.dataset.level); });
function step(n, done, now, text) {
  el('tb' + n).className = 'steptab ' + (done ? 'done' : now ? 'now' : 'later');
  el('m' + n).innerHTML = done ? CHECK : String(n);
  el('t' + n).textContent = text;
}
let active = null, lastNow = null;
function showStep(n) { active = n; renderTabs(); }
let FUNDCHK = {vault: null, state: null};   // mempool.space's last answer on this vault's funding
async function goSpend() {           // Legacy with the regtest node: going on mines the funding, unless it is mined already
  if (S.node && S.settings.network === 'regtest' && S.settings.mode === 'legacy' && S.funding && !S.spend) {
    try { await call('/api/node/mine', {what: 'funding', if_needed: true}); hideErr(); refresh(); } catch (e) { showErr(e.message); return; }
  } else if (S.settings.network === 'main' && S.funding && !S.spend) {   // mainnet: is the funding mined? Going on anyway is allowed
    const vault = S.vault; FUNDCHK = {vault, state: 'asking'}; fundWait(S);
    let r; try { r = await call('/api/funding_status', {}); } catch (e) { r = {state: 'unknown', why: e.message}; }
    if (S.vault !== vault) return;
    FUNDCHK = Object.assign({vault}, r); fundWait(S);
    if (r.state !== 'mined') return;
  }
  showStep(3);
}
function fundWait(s) {
  const c = FUNDCHK, seg = s.settings.mode === 'segwit', what = seg ? 'payment' : 'funding transaction';
  const on = c.vault === s.vault && !!c.state && c.state !== 'mined' && s.settings.network === 'main' && !!s.funding && !s.spend;
  el('fund_wait').classList.toggle('hidden', !on); el('b_recheck').disabled = c.state === 'asking';
  if (!on) return;
  el('fund_wait_text').textContent = c.state === 'asking' ? `Asking mempool.space whether the ${what} is mined…`
    : c.state === 'mempool' ? `Not mined yet: mempool.space has seen the ${what}, and it waits for a block.`
    : c.state === 'unseen' ? (seg ? 'Not mined yet: mempool.space does not know the payment. Check that your wallet sent it.'
                                  : 'Not mined yet: mempool.space does not show the funding transaction. Submit its hex to a miner, then wait for a block.')
    : `The check did not work: ${c.why}. See in a block explorer whether the ${what} is mined.`;
}
let SPENDCHK = {vault: null, state: null};  // mempool.space's last answer on this vault's spend
async function spendCheck() {
  const vault = S.vault; SPENDCHK = {vault, state: 'asking'}; spendWait(S);
  let r; try { r = await call('/api/spend_status', {}); } catch (e) { r = {state: 'unknown', why: e.message}; }
  if (S.vault !== vault) return;
  SPENDCHK = Object.assign({vault}, r); refresh();
}
function spendWait(s) {
  const c = SPENDCHK, seg = s.settings.mode === 'segwit';
  const on = c.vault === s.vault && !!c.state && c.state !== 'mined' && !!s.spend && !s.spend_mined;
  el('spend_wait').classList.toggle('hidden', !on); el('b_spend_check').disabled = c.state === 'asking';
  if (!on) return;
  el('spend_wait').textContent = c.state === 'asking' ? 'Asking mempool.space whether the spend is mined…'
    : c.state === 'mempool' ? 'Not mined yet: mempool.space has seen the spend, and it waits for a block. Check again in a while.'
    : c.state === 'unseen' ? (seg ? 'Not sent yet, as far as mempool.space knows: it has not seen the spend. Broadcast the hex above, then check again.'
                                  : 'Not mined yet: mempool.space does not show the spend. A nonstandard transaction shows there only once it is mined: submit the hex above to a miner, then wait for a block.')
    : `The check did not work: ${c.why}. See in a block explorer whether the spend is mined.`;
}
const OUT = 'target="_blank" rel="noopener"';   // a link away from the page opens beside it
function spendDone(s, up) {          // what is left to do once the spend is built, or that it is done
  const st = s.settings, seg = st.mode === 'segwit', m = s.spend_mined;
  if (m) return `Last confirmed mined: the spend was seen${m.height ? ' in block ' + Number(m.height).toLocaleString() : ''}. This vault is finished. Start the next vault for another payment.`;
  if (st.network === 'regtest') return up
    ? (seg ? 'Spend built, not sent yet. <b>Send it to the regtest node and mine it</b> finishes this vault.'
           : 'Spend built, not mined yet. <b>Mine it on the regtest node</b> finishes this vault.')
    : (seg ? 'Spend built, not sent yet. Send it to your regtest node (bitcoin-cli -regtest sendrawtransaction), then mine a block.'
           : 'Spend built, not mined yet. Mine it in a block of your regtest node (bitcoin-cli -regtest generateblock), after the funding.');
  const pages = (s.push_pages || []).map(u => `<a href="${esc(u)}" ${OUT}>${esc(u.replace('https://', ''))}</a>`).join(' or ');
  return seg
    ? `Spend built, not sent yet. Copy the hex below and broadcast it: paste it into a broadcast page, such as ${pages}, or run bitcoin-cli sendrawtransaction on a node of yours. Then check that it is mined.`
    : `Spend built, not sent yet. Copy the hex below and submit it to a miner, such as <a href="https://slipstream.mara.com/" ${OUT}>MARA Slipstream</a>, once the funding is mined. Then check that it is mined.`;
}
let toSeen = null;                   // the vault whose pay-to field the regtest wallet's address was offered to
function toNote() { const t = el('to_0') ? v('to_0') : ''; el('to_note').classList.toggle('hidden', !(S && S.node && S.settings.network === 'regtest' && t && t === S.node.address)); }
function renderTabs() {
  for (const n of [1, 2, 3]) { const on = n === active; el('tb' + n).setAttribute('aria-selected', on); el('tb' + n).tabIndex = on ? 0 : -1; el('st' + n).hidden = !on; }
}
document.querySelector('.steptabs').addEventListener('keydown', e => {
  if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
  const n = active || 1; showStep(e.key === 'ArrowRight' ? n % 3 + 1 : (n + 1) % 3 + 1); el('tb' + active).focus();
});
const JOBS = ['/api/node', '/api/node/pay', '/api/node/mine', '/api/new', '/api/deposit_paid', '/api/fundtx', '/api/spend', '/api/measure'];
function toOutput() {
  const o = el('outcard'), r = o.getBoundingClientRect();
  if (r.top < 0 || r.top > innerHeight - 120) o.scrollIntoView({behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth', block: 'start'});
}
let first = true, stateFailed = false; const drawn = {};
async function refresh(force) {
  let s; try { s = await call('/api/state'); } catch (e) {
    if (!(e instanceof TypeError)) { stateFailed = true; showErr(`The builder could not read this vault's folder (${e.message}). Check its files, or restart the builder.`); }
    return;                               // a TypeError: the builder is not answering, as when it was closed
  }
  if (stateFailed) { stateFailed = false; hideErr(); }     // answered again: that message is over
  S = s; const st = s.settings, seg = st.mode === 'segwit';
  const vk = JSON.stringify([s.vaults, s.vault]), switched = drawn.vault !== undefined && drawn.vault !== s.vault;
  if (vk !== drawn.vk) { vaultList(s); drawn.vk = vk; }
  drawn.vault = s.vault;
  if (switched) {                         // another vault: what was typed for the last one does not carry over
    drawRows([{to: '', sats: ''}]); document.querySelector('input[name=rest][value=row]').checked = true; el('change_note').classList.add('hidden');
    for (const k of ['sw_txid', 'sw_hex', 'paid_txid', 'paid_hex', 'coin', 'coin_sats', 'value', 'fund_fee_sats', 'change', 'signed', 'key_path', 'prev_hex']) el(k).value = '';
    el('spend_rate').value = '2'; el('fund_rate').value = '2'; clearFieldErrs();
    for (const k of ['sw_paste', 'lg_paste']) el(k).open = false;
  }
  if (first || force || switched) {
    for (const k of ['home', 'bitcoin_bin']) el(k).value = st[k];
    document.querySelectorAll('input[name=mode]').forEach(r => r.checked = r.value === st.mode);
    document.querySelectorAll('input[name=network]').forEach(r => r.checked = r.value === st.network);
    levelOptions(st.mode, st.level); first = false;
  }
  const hk = JSON.stringify(s.hardware);
  if (hk !== drawn.hw) { el('hardware').innerHTML = s.hardware.map(h => `<option value="${esc(h.key)}">${esc(h.label)}</option>`).join(''); drawn.hw = hk; }
  if (document.activeElement !== el('hardware')) el('hardware').value = st.hardware;
  el('slip').classList.toggle('hidden', seg);
  if (document.body.classList.contains('legacy') !== !seg) {    // Legacy PQSB pays one address, with no change
    document.body.classList.toggle('legacy', !seg);
    if (!seg) { document.querySelector('input[name=rest][value=row]').checked = true; drawRows(readRows().slice(0, 1).map(r => ({to: r.to, sats: ''}))); }
  }
  el('vname').textContent = s.vault === '.' ? '(vaults folder)' : s.vault; el('vpath').textContent = st.folder;
  el('problem').textContent = s.problem || ''; el('problem').classList.toggle('hidden', !s.problem);
  document.body.classList.toggle('damaged', !!s.problem);       // no steps, and no address to pay, for a damaged vault
  const fixed = !!s.folder_kind || !!s.problem;
  el('modeset').disabled = fixed; el('level').disabled = fixed;
  document.querySelectorAll('input[name=network]').forEach(r => r.disabled = fixed);
  el('fixed').classList.toggle('hidden', !fixed || !!s.problem);
  el('fixed').textContent = fixed ? 'Mode, network and level are fixed for this vault. They can be changed by starting a new vault.' : '';
  const reg = st.network === 'regtest';
  el('reg_box').classList.toggle('hidden', !reg);
  const node = s.node, up = !!node && reg;
  el('node_dot').classList.toggle('on', up);
  el('node_text').textContent = up ? `Regtest node running: block ${node.height ?? '?'}, wallet ${node.balance != null ? Number(node.balance).toLocaleString(undefined, {maximumFractionDigits: 8}) : '?'} BTC of play coins.`
                                   : 'Regtest node: not running. Start it for a wallet of play coins that pays and mines for you.';
  el('b_node').classList.toggle('hidden', up); el('b_node_stop').classList.toggle('hidden', !up);
  el('nodepay').classList.toggle('hidden', !(up && s.files.lock && !s.funding && !s.problem && !s.change_of));
  document.querySelectorAll('.nodeonly').forEach(x => x.classList.toggle('hidden', !up));
  if (up && node.address && toSeen !== s.vault) { toSeen = s.vault; if (!v('to_0') && !s.spend) { el('to_0').value = node.address; sized(); } }
  toNote();
  el('b_mine_spend').textContent = seg ? 'Send it to the regtest node and mine it' : 'Mine it on the regtest node';
  document.querySelectorAll('.mainonly').forEach(x => x.classList.toggle('hidden', reg));   // regtest funds from its node only
  el('machine').textContent = s.machine ? `This machine: ${s.machine}.` : '';
  el('lowlvl').classList.toggle('hidden', !(st.network === 'main' && st.mode === 'segwit' && Number(st.level) < 80));
  el('earlier').classList.toggle('hidden', !(st.mode === 'segwit' && (s.lock_kind === 'pins' || s.lock_kind === 'plain')));
  const col = s.table.columns.find(c => c.key === st.hardware), hwn = !col ? 'the chosen hardware' : col.key === 'auto' ? 'this machine' : col.label;
  el('est_short').innerHTML = s.estimate.when
    ? `<b>${s.estimate.seconds < 1 ? 'Under a second' : 'About ' + esc(s.estimate.when)}</b> to sign at ${esc(st.level)} bits on ${esc(hwn)}, on average.`
    : esc(s.estimate.text);
  const tk = JSON.stringify([s.table, st.hardware, st.level]);
  if (tk !== drawn.table) { const f = document.activeElement, fl = f && f.dataset ? (f.dataset.level || f.dataset.hw) : null;
    table(s.table, st); drawn.table = tk;
    if (fl) { const again = el('table').querySelector(`[data-level="${fl}"], [data-hw="${fl}"]`); if (again) again.focus(); } }
  explorerState(s);
  const made = s.files.lock, funded = !!s.funding, spent = !!s.spend, mined = s.spend_mined;   // spent: the spend is built
  step(1, made, !made, made ? `Set up: ${s.folder_kind ? (s.folder_kind[0] === 'segwit' ? 'SegWit' : 'Legacy') + ' PQSB, ' + s.folder_kind[1] + ' bits' : ''}` : 'Next');
  step(2, funded, made && !funded, funded ? 'Funded' : made ? 'Next' : 'After setup');
  step(3, !!mined, funded && !mined, mined ? (mined.height ? `Mined in block ${Number(mined.height).toLocaleString()}` : 'Mined')
    : spent ? 'Built: not mined yet' : funded ? 'Next' : 'After the funding');
  const nowStep = !made ? 1 : !funded && !spent ? 2 : 3;   // a vault with its spend is at the spend, funding file or none
  if (nowStep !== lastNow) {              // a new step opens itself, but the funding's result stays in view: step 2 says what
    if (!(lastNow === 2 && nowStep === 3 && active === 2 && !switched)) active = nowStep;      // happened, and its button goes on
    lastNow = nowStep;
  }
  renderTabs();
  el('b_new').disabled = made;
  el('s_new').textContent = made ? 'LOCK.json is in the folder.' : '';
  el('fund_segwit').classList.toggle('hidden', !seg); el('fund_legacy').classList.toggle('hidden', seg);
  el('address').textContent = s.address; el('addr_box').classList.toggle('hidden', !s.address);
  const op = s.outpoint ? s.outpoint.split(' ') : null;
  el('outpoint').textContent = op ? `Vault funded: ${Number(op[1]).toLocaleString()} sats, in ${op[0]}` +
    (s.change_from ? `, the change of ${s.change_from}'s spend. ` : '. ') +
    (s.change_from ? (up ? 'Once that spend is mined on the regtest node, the vault is ready to spend.' : 'Wait for that spend to be mined before you broadcast this one.')
      : up ? 'The payment is mined on the regtest node, so the vault is ready to spend.' : 'Wait for it to be mined before you broadcast the spend.') : '';
  el('outpoint').classList.toggle('hidden', !op);
  const waits = !!s.change_of;                               // made for another vault's change: it takes no payment
  el('awaits').classList.toggle('hidden', !waits);
  el('awaits').textContent = waits ? `This vault takes the change of ${s.change_of}'s spend, and no other payment: do not pay it. ` +
    `Its funding is that spend, once ${s.change_of} builds it. Open ${s.change_of} to go on with it.` : '';
  el('sw_first').classList.toggle('hidden', !!s.address || spent || waits); el('sw_manual').classList.toggle('hidden', funded || spent);
  el('used').classList.toggle('hidden', !spent || funded); el('sw_next').classList.toggle('hidden', !funded || spent);
  el('lg_manual').classList.toggle('hidden', funded || reg || spent);
  const fv = s.vbytes.funding, sv = s.vbytes.spend, n = x => x.toLocaleString();
  el('lg_two').textContent = !seg && fv ? `After your payment, Legacy PQSB takes two transactions, both sent to a miner: the funding ` +
    `transaction, about ${n(fv)} vB, and the spend, about ${n(sv)} vB. At 2 sat/vB their fees are about ${n(2 * fv)} and ${n(2 * sv)} sats, ` +
    `${n(2 * (fv + sv))} sats in all, taken from the coin you deposit. Deposit at least ${n(2 * fv + 10000)} sats at that rate: ` +
    `the funding's fee and the 10,000 sats the vault must hold.` : '';
  el('sw_amount').textContent = seg ? `Send one payment only: a vault holds one payment and is spent once. Any amount works above the ` +
    `spend's fee, which is taken from it: about ${n(sv)} vB, so ${n(2 * sv)} sats at 2 sat/vB.` : '';
  const hint = !reg || funded ? '' : !made ? (seg ? '' : "Set up the vault's secrets in step 1 first.")
    : up ? '' : 'Start the regtest node, under Regtest at the top of the page: its wallet funds the vault with one click.';
  el('reg_hint').textContent = hint; el('reg_hint').classList.toggle('hidden', !hint);
  el('funding_done').innerHTML = up
    ? (s.funding_mined ? 'Funding transaction mined on the regtest node: the deposit is in the vault, ready to spend.'
                       : 'Funding transaction ready: it moves the deposit into the vault. <b>Go on to the spend</b> mines it on the regtest node.')
    : 'Funding transaction ready. Copy the hex below and submit it to a miner that takes nonstandard transactions: paste it into the form of <a href="https://slipstream.mara.com/" target="_blank" rel="noopener">MARA Slipstream</a>, for example. Go on once it is mined.';
  fundWait(s); el('fund_check_note').classList.toggle('hidden', !(st.network === 'main' && funded && !spent));
  const minedHere = FUNDCHK.vault === s.vault && FUNDCHK.state === 'mined';
  el('deposit').textContent = s.deposit; el('dep_box').classList.toggle('hidden', !s.deposit);
  el('b_dep').classList.toggle('hidden', !!s.deposit || spent); el('b_dep').disabled = !made;
  for (const k of ['unsigned', 'funding', 'spend']) { el(k).textContent = s[k]; el(k + '_box').classList.toggle('hidden', !s[k]); }
  el('b_spend').disabled = !funded || spent;
  el('fund_first').classList.toggle('hidden', seg || !funded || spent || (up && s.funding_mined) || minedHere);
  el('fund_first').textContent = up ? 'Legacy: the funding transaction is not mined yet. Mining the spend on the regtest node mines it too.'
    : reg ? 'Legacy: the funding transaction (step 2) must be mined before the spend: mine it in a block of your regtest node.'
    : 'Legacy: submit the funding transaction (the hex in step 2) to a miner first. The spend is valid only once the funding is mined.';
  el('spend_note').textContent = (s.estimate.when ? `Searches for ${/^under/.test(s.estimate.when) ? '' : 'about '}${s.estimate.when} on average on the chosen hardware, then ` : 'Searches, then ') +
    'checks the spend with the model and the consensus library, and writes it only if both accept. A vault is spent once.';
  const ch = s.change;
  el('change_box').classList.toggle('hidden', !(spent && ch));
  if (spent && ch) {
    el('change_text').textContent = `Change: ${Number(ch.sats).toLocaleString()} sats to ${ch.name}, a new vault with secrets of its own. ` +
      (ch.funded ? `This spend is its funding: once it is mined, open ${ch.name} to spend the change.` : 'Its funding is being recorded.');
    el('b_change').onclick = () => openVault(ch.name);
  }
  const sd = spent ? spendDone(s, up) : '';
  if (sd !== drawn.sd) { el('spend_done').innerHTML = sd; drawn.sd = sd; }
  el('b_mine_spend').classList.toggle('hidden', !(up && spent && !mined));
  el('b_spend_check').classList.toggle('hidden', !(st.network === 'main' && spent));
  el('spend_check_note').classList.toggle('hidden', !(st.network === 'main' && spent));
  el('b_next').className = mined ? '' : 'quiet';            // the next vault leads once this one is finished
  spendWait(s);
  const j = s.job;
  el('job').textContent = j.kind ? `${j.kind}: ${j.running ? 'running' : (j.code === 0 ? 'done' : 'stopped with an error')}, ${j.seconds} s` : 'Nothing running.';
  el('job').className = j.running ? 'mute running' : (j.code === 0 ? 'ok' : (j.kind ? 'warn' : 'mute'));
  if (j.log.length) { el('log').textContent = j.log.join('\n'); el('log').scrollTop = el('log').scrollHeight; }
  sizeNow(); fees();
}

// ---- the Explorer tab: the explorer page of explorer/index.html, served by this tool with the index written in. It shows
// data downloaded from elsewhere, so it runs sandboxed in an origin of its own, without the token: this page reads nothing
// of it, and it tells this page only its height and what it shows (the message listener below).
let exHash = '', exLoads = 0;
function exSrc(hash) { return '/explorer?k=' + encodeURIComponent(EXK) + '&n=' + (++exLoads) + (hash ? '#' + hash : ''); }
const VIEWS = [['build', 'v_build'], ['explore', 'v_explore'], ['learn', 'v_learn']];
function showView(which, hash) {
  const ex = which === 'explore';
  document.body.classList.toggle('explore', ex); document.body.classList.toggle('learn', which === 'learn');
  for (const [v, id] of VIEWS) el(id).setAttribute('aria-selected', String(v === which));
  try { localStorage.setItem('pqsb-view', which); } catch (e) {}
  if (which === 'learn' && !el('lr_frame').getAttribute('src')) el('lr_frame').src = '/explainer?k=' + encodeURIComponent(LRK);
  if (!ex) return;
  const f = el('ex_frame');
  if (hash) exHash = hash;                                       // so a Refresh before the frame reports keeps it
  if (!f.getAttribute('src')) f.src = exSrc(hash);              // downloaded the first time the tab opens, not before
  else if (hash) f.src = exSrc(hash);
}
el('v_build').onclick = () => showView('build');
el('v_explore').onclick = () => showView('explore');
el('v_learn').onclick = () => showView('learn');
document.querySelector('.views').addEventListener('keydown', ev => {
  if (ev.key !== 'ArrowLeft' && ev.key !== 'ArrowRight') return;
  const i = VIEWS.findIndex(([, id]) => id === document.activeElement.id);
  const to = VIEWS[(i + (ev.key === 'ArrowRight' ? 1 : VIEWS.length - 1)) % VIEWS.length][1]; el(to).focus(); el(to).click();
});
el('ex_reload').onclick = () => { el('ex_frame').src = exSrc(exHash); };
addEventListener('message', ev => {      // from the explorer frame only, and only a height and a #txid or #height
  const f = el('ex_frame'), m = ev.data;
  if (ev.source !== f.contentWindow || !m || typeof m !== 'object' || m.pqsbExplorer !== 1) return;
  if (Number.isFinite(m.height)) f.style.height = Math.min(20000, Math.max(640, Math.round(m.height))) + 'px';
  if (typeof m.hash === 'string' && /^(#mempool|#[0-9a-f]{1,64}|#\d{1,9}|)$/.test(m.hash)) exHash = m.hash.slice(1);
});
addEventListener('message', ev => {
  const f = el('lr_frame'), m = ev.data;
  if (ev.source === f.contentWindow && m?.pqsbExplainer === 1 && Number.isFinite(m.height))
    f.style.height = Math.min(20000, Math.max(640, Math.ceil(m.height))) + 'px';
});
function explorerState(s) {
  const x = s.explorer || {};
  const links = [['funding', 'View this vault\'s funding'], ['spend', 'View this vault\'s spend']].filter(([k]) => x[k]);
  const key = JSON.stringify(links.map(([k]) => x[k]));
  if (key === drawn.ex) return; drawn.ex = key;
  el('ex_vault').innerHTML = links.map(([k, label]) => `<button type="button" class="quiet" data-ex="${esc(x[k])}">${label}</button>`).join('');
}
el('ex_vault').addEventListener('click', ev => { const b = ev.target.closest('[data-ex]'); if (b) showView('explore', b.dataset.ex); });
try { const v = localStorage.getItem('pqsb-view'); if (v === 'explore' || v === 'learn') showView(v); } catch (e) {}
setInterval(refresh, 1000); refresh();
addEventListener('load', () => {     // How it works is a file of this computer: loaded at the start, so its first click does not wait
  if (!el('lr_frame').getAttribute('src')) el('lr_frame').src = '/explainer?k=' + encodeURIComponent(LRK);
});
</script></body></html>
'''


# ---------------------------------------------------------------- the self-test, on regtest
def self_test(legacy_level='124', segwit_level='64'):
    """Both modes through the page's own calls, on a throwaway regtest node: SegWit PQSB funded from the lock's address,
    Legacy PQSB from the deposit address; each spend found, checked and mined, and a second spend refused; then this
    machine's rates measured for each mode."""
    import shutil
    import urllib.error
    global SETTINGS
    if not os.environ.get('BITCOIN_BIN'): sys.exit('--self-test needs BITCOIN_BIN')
    SETTINGS = None                              # the test keeps nothing for the next run
    srv = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f'http://127.0.0.1:{srv.server_address[1]}'
    failed = []

    def req(url, body=None, token=TOKEN):
        r = urllib.request.Request(base + url, data=None if body is None else json.dumps(body).encode(),
                                   headers={'X-Token': token, 'Content-Type': 'application/json'})
        try:
            with urllib.request.urlopen(r) as f: return f.status, json.loads(f.read())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b'{}')

    def wait():
        while True:
            _, s = req('/api/state')
            if not s['job']['running']: return s
            time.sleep(1)

    def check_(name, good, detail=''):
        print(f"  {'ok  ' if good else 'FAIL'} {name}" + (f'   [{detail}]' if detail else ''), flush=True)
        if not good: failed.append(name)

    def settings(folder, mode, level, hw='auto'):
        return req('/api/settings', dict(home=vroot, folder=folder, network='regtest', mode=mode, level=level, hardware=hw,
                                         bitcoin_bin=os.environ['BITCOIN_BIN']))
    vroot = tempfile.mkdtemp(prefix='pqsb-app-vaults-')

    check_('a request without the token is refused', req('/api/state', token='wrong')[0] == 403)
    page = urllib.request.Request(base + '/?t=' + TOKEN, headers={'Host': 'evil.example:80'})
    try: urllib.request.urlopen(page); host_refused = False
    except urllib.error.HTTPError as e: host_refused = e.code == 403
    check_('a request for another host name is refused', host_refused)

    folder = tempfile.mkdtemp(prefix='pqsb-app-', dir=vroot)
    settings(folder, 'segwit', '80', 'm3')
    _, s = req('/api/state')
    check_('the estimate: SegWit level 80 on the M3, from the measured rate', '80' in s['estimate']['text']
           and abs(s['estimate']['seconds'] - lock_of('segwit', '80').owner_tries() / estimates.P2WSH_M3_HYBRID) < 1, s['estimate']['text'])
    check_('the table: every SegWit level and every machine', len(s['table']['rows']) == len(LEVELS['segwit'])
           and len(s['table']['columns']) == 1 + len(estimates.HARDWARE))
    check_('a level of the other mode is refused', settings(folder, 'segwit', '124')[0] == 400)

    node = check.Node()
    try:
        for mode, level in (('segwit', segwit_level), ('legacy', legacy_level)):
            folder = tempfile.mkdtemp(prefix=f'pqsb-app-{mode}-', dir=vroot)
            print(f'{mode} PQSB at level {level}, in {folder}', flush=True)
            settings(folder, mode, level)
            req('/api/new', {}); s = wait()
            check_(f'{mode} new: LOCK.json written', s['job']['code'] == 0 and s['files']['lock'],
                   f"code {s['job']['code']}, {s['job']['kind']}, lock {s['files']['lock']}")
            if os.name == 'posix':
                check_('lock file mode 600', os.stat(path('lock')).st_mode & 0o777 == 0o600)
            else:
                print('  skip POSIX file mode checks on this platform')
            check_('the folder\'s lock keeps its mode and level', settings(folder, 'legacy' if mode == 'segwit' else 'segwit',
                   LEVELS['legacy' if mode == 'segwit' else 'segwit'][0])[0] == 400)
            if mode == 'segwit':
                addr = s['address']
                check_('the lock\'s own address: a regtest P2WSH address', addr.startswith('bcrt1q') and len(addr) == 64, addr)
                check_('no deposit address for SegWit PQSB', req('/api/deposit', {})[0] == 400)
                pid = node.call('sendtoaddress', addr, 0.001); node.call('generatetoaddress', 1, node.addr)
                code, d = req('/api/lock_paid', dict(txid=pid, hex=node.call('gettransaction', pid)['hex']))
                check_('the payment to the lock is the funding', code == 200 and d.get('sats') == 100_000, d.get('outpoint', d))
            else:
                code, d = req('/api/deposit', {})
                addr = d.get('address', '')
                check_('the deposit address: a regtest P2WPKH address', code == 200 and addr.startswith('bcrt1q'), addr)
                if os.name == 'posix':
                    check_('deposit key mode 600', os.stat(path('deposit_key')).st_mode & 0o777 == 0o600)
                pid = node.call('sendtoaddress', addr, 0.003); node.call('generatetoaddress', 1, node.addr)
                req('/api/deposit_paid', dict(txid=pid, hex=node.call('gettransaction', pid)['hex'], fee_rate=2)); s = wait()
                check_('the funding from the deposit: signed and accepted by the consensus library', s['job']['code'] == 0
                       and bool(s['funding']) and any('consensus library: accepted' in l for l in s['job']['log']))
                node.call('generateblock', node.addr, [s['funding']])
            t0 = time.time()
            req('/api/spend', dict(to=node.call('getnewaddress'), fee_rate=2)); s = wait()
            check_(f'{mode} spend: written, accepted by the model and the consensus library',
                   s['job']['code'] == 0 and bool(s['spend']) and any('model: accepted' in l and 'consensus library: accepted' in l for l in s['job']['log']),
                   f'{time.time() - t0:.0f} s; ' + next((l.strip() for l in s['job']['log'] if 'found by' in l or 'found in' in l),
                                                         ' | '.join(s['job']['log'][-3:])))
            raw = s['spend']
            if not raw: break
            if mode == 'segwit':
                check_('the SegWit spend passes the mempool under the default relay rules',
                       node.call('testmempoolaccept', [raw])[0]['allowed'])
                node.call('sendrawtransaction', raw); blk = node.call('generatetoaddress', 1, node.addr)[0]
            else:
                blk = node.call('generateblock', node.addr, [raw])['hash']
            txid = txm.parse_tx(bytes.fromhex(raw)).txid()
            check_('the spend is mined', node.call('getrawtransaction', txid, True, blk)['confirmations'] == 1, txid)
            code, d = req('/api/spend', dict(to=node.call('getnewaddress'), fee_rate=2)); s = wait()
            check_('a second spend of the lock is refused', code == 400 and 'built already' in d.get('error', '') and s['spend'] == raw)
            settings(folder, mode, level, 'auto')
            req('/api/measure', {}); s = wait()
            check_(f'this machine measured for {mode} PQSB, and the estimate uses it', s['job']['code'] == 0 and mode in MEASURED
                   and 'measured here' in s['estimate']['text'], s['estimate']['text'])
            v = next((x for x in s['vaults'] if x['path'] == folder), None)
            check_(f'{mode}: the vault in the list, its spend built, on regtest', bool(v) and v['status'] == 'spend built' and v['network'] == 'regtest'
                   and v['mode'] == mode and v['level'] == level and v['sats'], v and f"{v['name']}, {v['sats']:,} sats")
            code, _ = req('/api/vault', {'new': True}); _, s2 = req('/api/state')
            check_('a new vault: the next folder, nothing in it yet, its settings free', code == 200 and s2['vault'].startswith('vault-')
                   and not s2['files']['lock'] and s2['folder_kind'] is None, s2['vault'])
            code, _ = req('/api/vault', {'name': os.path.basename(folder)}); _, s3 = req('/api/state')
            check_('the spent vault opens again, with its own mode and level', code == 200 and s3['settings']['folder'] == folder
                   and s3['settings']['mode'] == mode and s3['settings']['level'] == level and bool(s3['spend']))

        # the page's own regtest node: a wallet of play coins that pays the vault and mines its transactions
        print('the page\'s regtest node', flush=True)
        code, _ = req('/api/node', {'start': True}); _, s = req('/api/state')
        check_('the regtest node starts, with a funded wallet', code == 200 and (s['node'] or {}).get('balance', 0) > 1, s['node'])
        for mode, level in (('segwit', segwit_level), ('legacy', legacy_level)):
            req('/api/vault', {'new': True}); _, s = req('/api/state')
            folder = s['settings']['folder']; settings(folder, mode, level)
            req('/api/new', {}); s = wait()
            code, d = req('/api/node/pay', {'sats': 300_000, 'fee_rate': 2}); s = wait()
            check_(f'{mode}: paid from the node\'s wallet, and the funding taken', code == 200 and bool(s['funding']), d)
            if mode == 'legacy':
                code, _ = req('/api/node/mine', {'what': 'funding'})
                check_('legacy: the funding mined by the node', code == 200)
            req('/api/spend', dict(to=NODE.call('getnewaddress'), fee_rate=2)); s = wait()
            signed = s['spend']
            if mode == 'legacy':
                restored = tempfile.mkdtemp(prefix='legacy-restored-', dir=vroot)
                for key in ('lock', 'kind'):
                    shutil.copy2(path(key, folder), path(key, restored))
                folder = restored
                code, _ = req('/api/vault', {'name': os.path.basename(restored)})
                _, s = req('/api/state')
                check_('Legacy restore recovers the signed spend without FUND.hex or LOCK.spend.hex',
                       code == 200 and s['settings']['folder'] == restored and not s['files']['funding']
                       and not s['files']['spend'] and bool(signed) and s['spend'] == signed)
            code, d = req('/api/node/mine', {'what': 'spend'})
            mined = NODE.call('getrawtransaction', d['txid'], True, NODE.call('getbestblockhash')) if code == 200 else {}
            check_(f'{mode}: the node mined the original signed bytes', mined.get('confirmations') == 1
                   and mined.get('hex') == signed, d)
            _, s = req('/api/state'); v = next((x for x in s['vaults'] if x['path'] == folder), None)
            check_(f'{mode}: the vault is spent, with the spend\'s block', bool(v) and v['status'] == 'spent' and bool(s['spend_mined'])
                   and s['spend_mined']['height'] == d.get('height'), s['spend_mined'])
        # two addresses, each its amount, and the rest to a new vault as change; then that vault's own spend
        req('/api/vault', {'new': True}); _, s = req('/api/state')
        folder = s['settings']['folder']; settings(folder, 'segwit', segwit_level)
        req('/api/new', {}); wait()
        req('/api/node/pay', {'sats': 300_000}); wait()
        a1, a2 = NODE.call('getnewaddress'), NODE.call('getnewaddress')
        code, d = req('/api/spend', dict(outputs=[dict(to=a1, sats='60000'), dict(to=a2, sats='40000')], change=True, fee_rate=2)); s = wait()
        t = txm.parse_tx(bytes.fromhex(s['spend'])) if s['spend'] else None
        check_('segwit: two addresses paid their amounts, and the rest to a new vault made for it, in one step',
               code == 200 and bool(t) and [v for v, _ in t.outputs[:2]] == [60_000, 40_000] and len(t.outputs) == 3
               and bool(s['change']) and s['change']['funded'] and s['change']['sats'] == t.outputs[2][0], s['change'] or d)
        if t:
            check_('the spend with change passes the mempool under the default relay rules', NODE.call('testmempoolaccept', [s['spend']])[0]['allowed'])
            req('/api/node/mine', {'what': 'spend'})
            code, _ = req('/api/vault', {'name': s['change']['name']}); _, s2 = req('/api/state')
            check_('the change vault opens funded by that spend, as its change', code == 200 and bool(s2['outpoint'])
                   and s2['change_from'] == os.path.basename(folder), s2['outpoint'])
            req('/api/spend', dict(outputs=[dict(to=NODE.call('getnewaddress'), sats='')], fee_rate=2)); s2 = wait()
            code, d = req('/api/node/mine', {'what': 'spend'}); _, s2 = req('/api/state')
            check_('the change vault spent and mined in its turn', code == 200 and bool(s2['spend_mined']), d)
        h = NODE.call('getblockcount'); req('/api/node', {'stop': True}); req('/api/node', {'start': True}); _, s = req('/api/state')
        check_('the node restarts on the same chain and wallet', (s['node'] or {}).get('height') == h and s['node']['balance'] > 1,
               f'block {h}')
    finally:
        stop_node(); node.stop(); srv.shutdown()
    print(f'\n{len(failed)} failed')
    return 1 if failed else 0


def open_in_browser(url):
    """Opens the page without the token on the browser's command line, where other users of this computer could read
    it: the browser is given a file only this user can read, which sends it on to the address, and is removed after."""
    try:
        fd, name = tempfile.mkstemp(prefix='pqsb-open-', suffix='.html')          # mode 600

        def remove():
            try: os.remove(name)
            except OSError: pass
        atexit.register(remove)
        with os.fdopen(fd, 'w') as f:
            f.write('<!doctype html><meta charset="utf-8"><meta name="referrer" content="no-referrer">'
                    f'<meta http-equiv="refresh" content="0;url={url}"><title>PQSB</title>')
        t = threading.Timer(60, remove); t.daemon = True; t.start()
        if webbrowser.open(pathlib.Path(name).as_uri()): return
    except OSError:
        pass
    print('Open the address printed above in your browser.', flush=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--port', type=int, default=0, help='the port on 127.0.0.1; any free one by default')
    ap.add_argument('--no-browser', action='store_true')
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--legacy-level', default='124', choices=LEVELS['legacy'], help='the self-test\'s Legacy PQSB level')
    ap.add_argument('--segwit-level', default='64', choices=LEVELS['segwit'], help='the self-test\'s SegWit PQSB level')
    a = ap.parse_args()
    if a.self_test: sys.exit(self_test(a.legacy_level, a.segwit_level))
    STATE['bitcoin_bin'] = STATE['bitcoin_bin'] or str(saved().get('bitcoin_bin') or '')   # BITCOIN_BIN, or last run's folder
    open_latest()
    srv = ThreadingHTTPServer(('127.0.0.1', a.port), Handler)
    url = f'http://127.0.0.1:{srv.server_address[1]}/?t={TOKEN}'
    print(f'PQSB spend: {url}\nThe address holds a session token: keep it to yourself. Ctrl-C stops the page.', flush=True)
    if not a.no_browser: open_in_browser(url)
    try: srv.serve_forever()
    except KeyboardInterrupt: pass


if __name__ == '__main__':
    main()
