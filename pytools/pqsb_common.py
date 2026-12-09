"""Shared helpers for the tools in pytools/: where the qsb2 engine is, coins and outputs, the PQAT payload envelope,
the shape of a PQSB witness script, and the checks every spend runs before it is written.

The tools reuse the engine rather than carry their own copy: secp256k1 and ECDSA (qsb2/ecc.py), transactions, BIP 143
and addresses (qsb2/tx.py), the script model (qsb2/model.py), Bitcoin Core's consensus library (qsb2/check.py, through
verifier/), the lock with tags (qsb2/p2wsh_tags.py), the solver, and the CLI's private-file writes and sign-once guard
(qsb2/cli.py). Set QSB2_PATH to the folder that holds qsb2/ if this checkout's layout differs."""
import hashlib
import json
import math
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ENGINE = os.environ.get('QSB2_PATH') or os.path.join(os.path.dirname(HERE), 'pqai-btc-everything', 'implementation-app')
if not os.path.isdir(os.path.join(ENGINE, 'qsb2')):
    raise SystemExit(f'qsb2 not found in {ENGINE}: set QSB2_PATH to the folder that holds qsb2/')
if ENGINE not in sys.path: sys.path.insert(0, ENGINE)

from qsb2 import check, ecc, model, p2wsh_tags, predicate as pr               # noqa: E402
from qsb2 import cli as qcli                                                    # noqa: E402
from qsb2.script import (push, parse, push_value, decode_num, separators_after, OP_CODESEPARATOR,   # noqa: E402
                         OP_CHECKSIG, OP_CHECKMULTISIG, OP_SIZE, OP_EQUALVERIFY)
from qsb2.tx import (Tx, Input, parse_tx, script_of_address, p2wsh_address, segwit_address, dust,  # noqa: E402
                     outputs_size, HRP)

NETWORKS = tuple(HRP)
OP_RETURN = 0x6a
RELAY_DATA = 80                  # data bytes of one OP_RETURN that every relaying node takes (an 83-byte script)
RBF = 0xfffffffd                 # a sequence number that signals replacement, with no relative time lock


# ---------------------------------------------------------------- input
def hex_or_file(v, what):
    """Bytes from hex given inline or from a file that holds hex."""
    text = v
    if os.path.exists(v):
        with open(v) as f: text = f.read()
    text = text.strip()
    try: return bytes.fromhex(text)
    except ValueError: raise SystemExit(f'{what}: not hex, and no file of that name') from None


def load_json(path, what='file'):
    try:
        with open(path) as f: return json.load(f)
    except FileNotFoundError: raise SystemExit(f'{path}: no such {what}') from None
    except json.JSONDecodeError: raise SystemExit(f'{path}: not JSON') from None


def write_public(path, d, force=False):
    """A file others may read (a request, a signature, a record): refuses to overwrite one unless force."""
    if os.path.exists(path) and not force: raise SystemExit(f'{path} exists: refusing to overwrite it')
    with open(path, 'w') as f: json.dump(d, f, indent=1); f.write('\n')


def write_secret_new(path, d):
    """A new file of secrets, mode 600, on the disk before the call returns (qsb2's own lock-file write)."""
    if os.path.exists(path): raise SystemExit(f'{path} exists: one file a lock, and a lock is funded once')
    qcli._write_secret(path, d)


def write_secret_update(path, d):
    qcli._write_secret(path, d, new=False)


def read_password(path=None, confirm=False, what='password'):
    """The password's bytes: from a file (one trailing newline dropped), else typed twice when confirm."""
    if path:
        with open(path, 'rb') as f: pw = f.read()
        if pw.endswith(b'\r\n'): pw = pw[:-2]
        elif pw.endswith(b'\n'): pw = pw[:-1]
        return pw
    import getpass
    pw = getpass.getpass(f'{what}: ').encode()
    if confirm and getpass.getpass(f'{what} again: ').encode() != pw: raise SystemExit('the two entries differ')
    return pw


# ---------------------------------------------------------------- coins
def coin(a, spk):
    """(txid, vout, sats, funding hex or None) of the coin a spend takes: the output of --funding that pays spk (--vout
    picks one if it pays spk more than once), or --outpoint with --amount. A wrong amount makes every signature of
    the spend invalid, so --funding is the safer way."""
    if getattr(a, 'funding', None):
        raw = hex_or_file(a.funding, '--funding')
        try: f = parse_tx(raw)
        except (ValueError, IndexError, struct.error): raise SystemExit('--funding is not a transaction') from None
        hits = [i for i, (_, s) in enumerate(f.outputs) if s == spk]
        if not hits: raise SystemExit('no output of the funding transaction pays this lock')
        if a.vout is not None:
            if a.vout not in hits: raise SystemExit(f'--vout {a.vout} does not pay this lock (outputs {hits} do)')
            hits = [a.vout]
        if len(hits) > 1: raise SystemExit(f'the funding transaction pays this lock {len(hits)} times (outputs {hits}): name one with --vout')
        if a.outpoint and a.outpoint.lower() != f'{f.txid()}:{hits[0]}':
            raise SystemExit('--outpoint is not the output of --funding that pays this lock')
        return f.txid(), hits[0], f.outputs[hits[0]][0], raw.hex()
    if not (a.outpoint and a.amount): raise SystemExit('name the coin: --funding TX (hex or a file), or --outpoint TXID:N with --amount SATS')
    m = re.fullmatch(r'([0-9a-fA-F]{64}):(\d{1,6})', a.outpoint)
    if not m: raise SystemExit('--outpoint is TXID:N')
    if a.amount <= 0: raise SystemExit('--amount is in sats, above 0')
    return m.group(1).lower(), int(m.group(2)), a.amount, None


def coin_flags(p):
    p.add_argument('--funding', help='the funding transaction, hex or a file of hex (preferred: its amount is read, not typed)')
    p.add_argument('--vout', type=int, help='with --funding: the output to spend, when it pays the lock more than once')
    p.add_argument('--outpoint', help='TXID:N of the coin, without --funding')
    p.add_argument('--amount', type=int, help='the coin\'s sats, without --funding')


def fee_flags(p):
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument('--fee', type=int, help='the fee in sats')
    g.add_argument('--fee-rate', type=float, help='sats a vbyte, against the most the spend can weigh')
    p.add_argument('--low-fee', action='store_true', help='write a spend under 1 sat/vB all the same')


def fee_of(a, vsize):
    """The fee for a spend of at most vsize vB: --fee, or --fee-rate times vsize, rounded up. Under 1 sat/vB refused."""
    fee = a.fee if a.fee is not None else math.ceil(a.fee_rate * vsize)
    if fee <= 0: raise SystemExit('the fee is in sats, above 0')
    if fee < vsize and not a.low_fee:
        raise SystemExit(f'a fee of {fee:,} sats is under 1 sat/vB for this spend of up to {vsize:,} vB, and many nodes relay '
                         'nothing below that (--low-fee writes it all the same)')
    return fee


def address_scripts(tos, network):
    """The script of each --to ADDRESS[:SATS], in order: for sizing before the amounts are known."""
    out = []
    for t in tos or ():
        addr = str(t).strip().partition(':')[0]
        try: out.append(script_of_address(addr, network))
        except (ValueError, IndexError, OverflowError): raise SystemExit(f'--to {t}: not an address of {network}') from None
    return out


def pay(tos, amount, fee, network, own):
    """qsb2's --to rules: ADDRESS:SATS pays that many, one bare ADDRESS takes the rest, never the lock's own address."""
    return qcli.pay_outputs(list(tos), amount, fee, network, own=own)


def describe_output(spk, network):
    if spk[:1] == bytes([OP_RETURN]): return 'OP_RETURN ' + op_return_data(spk).hex()
    try: return address_of(spk, network)
    except ValueError: return 'script ' + spk.hex()


def address_of(spk, network):
    if len(spk) in (22, 34) and spk[0] == 0 and spk[1] == len(spk) - 2: return segwit_address(network, 0, spk[2:])
    if len(spk) == 34 and spk[0] == 0x51 and spk[1] == 32: return segwit_address(network, 1, spk[2:])
    raise ValueError('not a SegWit v0 or v1 output')


def p2wsh_spk(script):
    return b'\x00\x20' + hashlib.sha256(script).digest()


# ---------------------------------------------------------------- OP_RETURN and the PQAT envelope
MAGIC, VERSION = b'PQAT', 1
KINDS = {1: 'text', 2: 'document SHA-256', 3: 'next vault by output index', 4: 'next vault by script hash', 5: 'raw bytes'}
FLAG_CHAIN = 1
BODY_MAX = RELAY_DATA - 7


def envelope(kind, body, chain=False, allow_large=False):
    if kind not in KINDS: raise ValueError('no such kind')
    if len(body) > BODY_MAX and not allow_large:
        raise SystemExit(f'the body is {len(body)} bytes; {BODY_MAX} fit in the {RELAY_DATA} bytes every node relays '
                         '(--allow-large for nodes that take more)')
    return MAGIC + bytes([VERSION, kind, FLAG_CHAIN if chain else 0]) + body


def open_envelope(data):
    """(kind, flags, body) of a PQAT payload, or None if the data is not one."""
    if len(data) < 7 or data[:4] != MAGIC or data[4] != VERSION or data[5] not in KINDS: return None
    return data[5], data[6], data[7:]


def op_return_script(data):
    """OP_RETURN with the data, in pushes of at most 520 bytes."""
    if not data: return bytes([OP_RETURN])
    return bytes([OP_RETURN]) + b''.join(push(data[i:i + 520]) for i in range(0, len(data), 520))


def op_return_data(spk):
    """The bytes an OP_RETURN script pushes, joined; None if it is not push-only after OP_RETURN."""
    out = b''
    for o, item in parse(spk[1:]):
        v = push_value(o, item)
        if v is None: return None
        out += v
    return out


def payload_args(p, change=False, required=True):
    g = p.add_mutually_exclusive_group(required=required)
    g.add_argument('--text', help='kind 1: a UTF-8 statement')
    g.add_argument('--doc', help='kind 2: a file, whose SHA-256 is written')
    g.add_argument('--data-hex', help='kind 5: raw bytes, as hex')
    g.add_argument('--next-vault', nargs='?', const='change', metavar='ADDR|LOCK.json',
                   help='kind 4: the next vault by script hash, from a P2WSH address or a lock file' +
                        ('; with no value, the change vault by its output index (kind 3)' if change else ''))
    if not change: g.add_argument('--next-index', type=int, help='kind 3: the next vault by the index of its output')
    p.add_argument('--chain', action='store_true', help='flag bit 0: the change vault continues this identity')
    p.add_argument('--allow-large', action='store_true', help=f'more than {RELAY_DATA} bytes of data, for nodes that relay it')


def payload_of(a, network, change_vout=None):
    """(kind, body) from the payload flags; None if none was given. change_vout: the change vault's output index, for
    --next-vault with no value."""
    if a.text is not None: return 1, a.text.encode()
    if a.doc is not None:
        with open(a.doc, 'rb') as f: return 2, hashlib.sha256(f.read()).digest()
    if a.data_hex is not None:
        try: return 5, bytes.fromhex(a.data_hex)
        except ValueError: raise SystemExit('--data-hex: not hex') from None
    if getattr(a, 'next_index', None) is not None:
        if not 0 <= a.next_index <= 255: raise SystemExit('--next-index: 0 to 255')
        return 3, bytes([a.next_index])
    if a.next_vault is not None:
        if a.next_vault == 'change':
            if change_vout is None: raise SystemExit('--next-vault with no value names the change vault: give --change-vault')
            return 3, bytes([change_vout])
        return 4, vault_program(a.next_vault, network)
    return None


def vault_program(v, network):
    """The 32-byte P2WSH program of a vault named by its address or by its lock file."""
    if os.path.exists(v):
        d = load_json(v, 'lock file')
        return hashlib.sha256(bytes.fromhex(d['script'])).digest()
    try: spk = script_of_address(v, network)
    except (ValueError, IndexError, OverflowError): raise SystemExit(f'{v}: not a lock file, nor an address of {network}') from None
    if spk[:2] != b'\x00\x20': raise SystemExit(f'{v}: not a P2WSH address, as a vault\'s is')
    return spk[2:]


def show_payload(data, outputs=None, network='main'):
    """Lines that say what a payload holds."""
    got = open_envelope(data)
    if not got: return [f'not a PQAT payload: {data.hex()}']
    kind, flags, body = got
    lines = [f'PQAT v{VERSION}, kind {kind} ({KINDS[kind]}), flags {flags:#04x}'
             + (' (the change vault continues this identity)' if flags & FLAG_CHAIN else '')]
    if kind == 1:
        try: lines.append(f'text: {body.decode()!r}')
        except UnicodeDecodeError: lines.append(f'text, not UTF-8: {body.hex()}')
    elif kind == 2: lines.append(f'document SHA-256: {body.hex()}')
    elif kind == 3:
        i = body[0] if len(body) == 1 else None
        where = describe_output(outputs[i][1], network) if outputs and i is not None and i < len(outputs) else '?'
        lines.append(f'next vault: output {i}, {where}')
    elif kind == 4:
        lines.append(f'next vault: {segwit_address(network, 0, body)}' if len(body) == 32 else f'next vault, a bad hash: {body.hex()}')
    else: lines.append(f'bytes: {body.hex()}')
    return lines


# ---------------------------------------------------------------- the shape of a PQSB witness script
def pqsb_shape(script):
    """What a witness script is, read from its bytes: dict(n commitments, h positions, limits, tail 'single' or
    'multisig', keys, k), or None if it does not have the shape of SegWit PQSB's lock. The shape alone proves nothing:
    the model and the consensus library check the spend."""
    try: items = list(parse(script))
    except (ValueError, IndexError): return None
    n = 0
    while n < len(items) and items[n][0] == 20: n += 1
    limits = [decode_num(push_value(*items[i + 1])) for i in range(len(items) - 2)
              if items[i][0] == OP_SIZE and push_value(*items[i + 1]) is not None and items[i + 2][0] == OP_EQUALVERIFY]
    h = sum(1 for o, _ in items if o == OP_CODESEPARATOR)
    if n < 20 or not h or len(limits) != h: return None
    small = lambda it: it[0] - 0x50 if 0x51 <= it[0] <= 0x60 else None
    last = items[-1][0]
    if last == OP_CHECKSIG and items[-2][0] == 33:
        return dict(n=n, h=h, limits=limits, tail='single', keys=[items[-2][1][1:]], k=1)
    if last == OP_CHECKMULTISIG:
        nk = small(items[-2])
        if not nk or len(items) < nk + 4: return None
        keys = [it[1][1:] for it in items[-2 - nk:-2]]
        k = small(items[-3 - nk])
        if not k or k > nk or any(len(x) != 33 for x in keys): return None
        return dict(n=n, h=h, limits=limits, tail='multisig', keys=keys, k=k)
    return None


def levels_matching(limits, n=None):
    """The levels of qsb2's lock with tags whose lengths are these, and whose commitments are n if given."""
    return [b for b, (lim, m, *_rest) in sorted(p2wsh_tags.LEVELS.items()) if list(lim) == list(limits) and (n is None or m == n)]


def script_code(script):
    """The script code of the last signature check: the witness script after its last OP_CODESEPARATOR."""
    return script[([0] + separators_after(script))[-1]:]


# ---------------------------------------------------------------- checks
def checks(script, tx, amount, index=0, network='regtest', allow_large=False):
    """Runs every check on input `index`, a P2WSH spend of `script`: the script model, Bitcoin Core's consensus
    library (None if verifier/ is not built), the P2WSH relay limits and the output rules. Returns (model ok,
    consensus, relay problems, the model's words)."""
    wit = tx.inputs[index].witness
    good, why, _ = model.run(script, wit[:-1], tx, index, amount, legacy=False)
    c = check.consensus_output(tx.serialize().hex(), p2wsh_spk(script), amount, index)
    relay = model.p2wsh_relay_rules(wit) + output_rules(tx, allow_large)
    return good, c, relay, why


def output_rules(tx, allow_large=False):
    """The relay rules on outputs that the tools can break: dust, and OP_RETURN size unless allowed."""
    out, data = [], 0
    for i, (v, spk) in enumerate(tx.outputs):
        if spk[:1] == bytes([OP_RETURN]):
            if v: out.append(f'output {i}: an OP_RETURN with value')
            if op_return_data(spk) is None: out.append(f'output {i}: an OP_RETURN that is not push-only')
            data += len(spk)
        elif v < dust(spk): out.append(f'output {i}: {v} sats, under the {dust(spk)} nodes relay')
    if not allow_large and (data > RELAY_DATA + 3 or sum(s[:1] == bytes([OP_RETURN]) for _, s in tx.outputs) > 1):
        out.append(f'OP_RETURN over the {RELAY_DATA + 3}-byte script some nodes still hold to (--allow-large)')
    return out


def say_checks(got, network, file=None):
    good, c, relay, why = got
    print(f'model: {why}; consensus library: {qcli._yes(c)}; relay rules: {"; ".join(relay) or "all hold"}', file=file or sys.stdout)
    if not good or c is False: raise SystemExit('not written: a check refused it')
    if network == 'main' and c is not True: raise SystemExit('mainnet needs a built consensus verifier that accepts the spend')


def require_verifier(network):
    qcli._require_mainnet_verifier(network)


def disasm(script):
    """The script as opcodes: pushes in hex, small numbers as OP_N."""
    names = {0x00: 'OP_0', 0x4f: 'OP_1NEGATE', 0x61: 'OP_NOP', 0x69: 'OP_VERIFY', 0x6a: 'OP_RETURN', 0x6d: 'OP_2DROP',
             0x75: 'OP_DROP', 0x76: 'OP_DUP', 0x78: 'OP_OVER', 0x79: 'OP_PICK', 0x7a: 'OP_ROLL', 0x82: 'OP_SIZE',
             0x87: 'OP_EQUAL', 0x88: 'OP_EQUALVERIFY', 0x93: 'OP_ADD', 0x94: 'OP_SUB', 0x90: 'OP_ABS', 0xa6: 'OP_RIPEMD160',
             0xa8: 'OP_SHA256', 0xa9: 'OP_HASH160', 0xab: 'OP_CODESEPARATOR', 0xac: 'OP_CHECKSIG',
             0xad: 'OP_CHECKSIGVERIFY', 0xae: 'OP_CHECKMULTISIG', 0xaf: 'OP_CHECKMULTISIGVERIFY', 0x6e: 'OP_2DUP',
             0x6f: 'OP_3DUP'}
    out = []
    for o, item in parse(script):
        if 0x51 <= o <= 0x60: out.append(f'OP_{o - 0x50}')
        elif o in names: out.append(names[o])
        elif o <= 0x4e: out.append(f'<{push_value(o, item).hex()}>')
        else: out.append(f'OP_{o:#04x}')
    return ' '.join(out)


def vsize_of(items, scripts):
    """The vsize of a one-input P2WSH spend with witness items of these lengths, paying outputs with these scripts."""
    size = lambda n: 1 if n < 253 else 3
    witness = 2 + size(len(items)) + sum(size(n) + n for n in items)
    base = 4 + 1 + 41 + outputs_size(scripts) + 4
    return -(-(4 * base + witness) // 4)
