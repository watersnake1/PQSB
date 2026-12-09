#!/usr/bin/env python3
"""pwlock.py: coins locked to a password, as P2WSH outputs. Builds and signs; never broadcasts.

    new LOCK.json --network NET [--type sig|bare] [--random] [--password-file F]
                                    the lock file (mode 600); prints the address to fund and the script
    show LOCK.json                  the lock's address and script, in opcodes
    spend LOCK.json (--funding TX [--vout N] | --outpoint TXID:N --amount SATS) --to ADDR[:SATS] ...
          (--fee SATS | --fee-rate R) [--op-return-hex H | --op-return-text T] [--password-file F] [--out FILE]
                                    checks the password against the lock's hash, sizes the fee, signs, checks with
                                    the script model and Bitcoin Core's consensus library, prints or writes the spend

The signed lock (default) needs the password and the lock's key:

    OP_SHA256 <SHA256(password)> OP_EQUALVERIFY <pubkey> OP_CHECKSIG      witness: <sig> <password> <script>

The bare lock needs only the password, and is for public bounties: anyone who sees a spend in the mempool can copy
the password into a transaction of their own with a higher fee. Send a bare-lock claim privately to a miner.

    OP_SHA256 <SHA256(password)> OP_EQUAL                                  witness: <password> <script>

Either way the address commits to the hash, so anyone can test guesses offline against it, with no deadline: only a
high-entropy secret is safe (--random makes 32 random bytes). The signed lock is as quantum-safe as its ECDSA key,
that is, not at all once the key is known: see pqsb_attest.py and pqsb_multisig.py for spends that are.
"""
import argparse
import hashlib
import os
import secrets
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pqsb_common as C                                                          # noqa: E402
from pqsb_common import ecc, Tx, Input, push                                     # noqa: E402

OP_SHA256, OP_EQUAL, OP_EQUALVERIFY, OP_CHECKSIG = 0xa8, 0x87, 0x88, 0xac
MAX_PASSWORD = 80                     # bytes: standard relay refuses a longer witness item


def lock_script(kind, digest, pub=None):
    if kind == 'bare': return bytes([OP_SHA256]) + push(digest) + bytes([OP_EQUAL])
    return bytes([OP_SHA256]) + push(digest) + bytes([OP_EQUALVERIFY]) + push(pub) + bytes([OP_CHECKSIG])


def check_password(pw):
    if not pw: raise SystemExit('an empty password')
    if len(pw) > MAX_PASSWORD: raise SystemExit(f'the password is {len(pw)} bytes; standard relay takes at most {MAX_PASSWORD}')


def load(path):
    d = C.load_json(path, 'lock file')
    if d.get('tool') != 'pwlock': raise SystemExit(f'{path}: not a lock file of pwlock.py')
    script = bytes.fromhex(d['script'])
    pub = ecc.compress(ecc.mul(int(d['key'], 16))) if d['type'] == 'sig' else None
    if lock_script(d['type'], bytes.fromhex(d['hash']), pub) != script:
        raise SystemExit(f'{path}: the hash and key do not give the script of this file')
    return d, script


def cmd_new(a):
    if os.path.exists(a.file): raise SystemExit(f'{a.file} exists')
    if a.random:
        pw = secrets.token_bytes(32)
    else:
        pw = C.read_password(a.password_file, confirm=True)
        if len(pw) < 16: print(f'warning: a {len(pw)}-byte password can be guessed offline against the address; '
                               '--random makes 32 random bytes', file=sys.stderr)
    check_password(pw)
    digest = hashlib.sha256(pw).digest()
    d = dict(tool='pwlock', version=1, network=a.network, type=a.type, hash=digest.hex(), spent_by=None)
    pub = None
    if a.type == 'sig':
        key = 1 + secrets.randbelow(ecc.N - 1)
        pub = ecc.compress(ecc.mul(key))
        d['key'] = '%064x' % key
    script = lock_script(a.type, digest, pub)
    d.update(script=script.hex(), address=C.p2wsh_address(a.network, script))
    if a.random: d['password_hex'] = pw.hex()             # nowhere else to keep it: the file then holds both factors
    C.write_secret_new(a.file, d)
    print(f'{a.file}: a {"signed" if a.type == "sig" else "bare"} password lock on {a.network}')
    print(f'script: {C.disasm(script)}')
    print(f'fund: {d["address"]}')
    if a.random: print(f'the random secret is in {a.file} (password_hex)' + (': it holds both the key and the secret' if a.type == 'sig'
                                                                              else '') + '; back it up')
    elif a.type == 'sig': print(f'back up {a.file}: a spend needs its key and the password')
    if a.type == 'bare':
        print('a bare lock: anyone who sees the password in a spend can take the coin first. For bounties only; '
              'send a claim privately to a miner.', file=sys.stderr)


def cmd_show(a):
    d, script = load(a.file)
    print(f'{d["type"]} lock on {d["network"]}: {d["address"]}')
    print(f'SHA256(password): {d["hash"]}')
    print(f'script ({len(script)} bytes): {script.hex()}')
    print(f'opcodes: {C.disasm(script)}')
    if d.get('spent_by'): print(f'spent by {d["spent_by"]}: the password is public since then')


def build(d, script, pw, txid, vout, amount, outs):
    tx = Tx(2, 0)
    tx.inputs.append(Input(txid, vout, C.RBF))
    tx.outputs = outs
    if d['type'] == 'bare':
        tx.inputs[0].witness = [pw, script]
    else:
        z = tx.bip143_digest(0, script, amount)
        tx.inputs[0].witness = [ecc.der(*ecc.sign(int(d['key'], 16), z)), pw, script]
    return tx


def cmd_spend(a):
    d, script = load(a.file)
    net, spk = d['network'], C.p2wsh_spk(script)
    C.require_verifier(net)
    txid, vout, amount, funding = C.coin(a, spk)
    pw = bytes.fromhex(d['password_hex']) if d.get('password_hex') and not a.password_file else C.read_password(a.password_file)
    if hashlib.sha256(pw).digest().hex() != d['hash']: raise SystemExit('wrong password: its SHA-256 is not the lock\'s')
    check_password(pw)
    if d.get('spent_by'):
        print(f'warning: this lock was spent before, by {d["spent_by"]}: its password is public' +
              (', so anyone can take this coin first' if d['type'] == 'bare' else ''), file=sys.stderr)
    data = None
    if a.op_return_hex is not None or a.op_return_text is not None:
        data = bytes.fromhex(a.op_return_hex) if a.op_return_hex is not None else a.op_return_text.encode()
        if d['type'] == 'bare': print('warning: a bare lock signs nothing: anyone can change this data, or the outputs', file=sys.stderr)
    extra = [C.op_return_script(data)] if data is not None else []
    items = [len(pw), len(script)] if d['type'] == 'bare' else [73, len(pw), len(script)]
    most = C.vsize_of(items, C.address_scripts(a.to, net) + extra)
    fee = C.fee_of(a, most)
    outs = C.pay(a.to, amount, fee, net, own=(spk,)) + [(0, s) for s in extra]
    tx = build(d, script, pw, txid, vout, amount, outs)
    C.say_checks(C.checks(script, tx, amount, network=net, allow_large=a.allow_large), net, file=sys.stderr)
    raw = tx.serialize().hex()
    print(f'spend {tx.txid()}: {len(outs)} output(s), fee {fee:,} sats, {tx.vsize():,} vB ({fee / tx.vsize():.2f} sat/vB)',
          file=sys.stderr)
    if a.out:
        with open(a.out, 'w') as f: f.write(raw + '\n')
        print(f'written to {a.out}; broadcast it from your own node', file=sys.stderr)
    else:
        print(raw)
    d['spent_by'] = tx.txid()
    C.write_secret_update(a.file, d)


def main(argv=None):
    p = argparse.ArgumentParser(prog='pwlock.py', description=__doc__.split('\n\n')[0])
    sub = p.add_subparsers(dest='cmd', required=True)
    s = sub.add_parser('new', help='make a lock file and print the address to fund')
    s.add_argument('file')
    s.add_argument('--network', required=True, choices=C.NETWORKS)
    s.add_argument('--type', choices=('sig', 'bare'), default='sig', help='sig (default): password and key; bare: password only, for bounties')
    s.add_argument('--random', action='store_true', help='a 32-byte random secret in place of a typed password, kept in the lock file')
    s.add_argument('--password-file', help='read the password from this file instead of typing it')
    s.set_defaults(fn=cmd_new)
    s = sub.add_parser('show', help='the lock\'s address and script')
    s.add_argument('file')
    s.set_defaults(fn=cmd_show)
    s = sub.add_parser('spend', help='sign a spend of a coin the lock holds')
    s.add_argument('file')
    C.coin_flags(s)
    s.add_argument('--to', action='append', required=True, metavar='ADDR[:SATS]', help='repeat for several; one bare address takes the rest')
    C.fee_flags(s)
    g = s.add_mutually_exclusive_group()
    g.add_argument('--op-return-hex', help='an OP_RETURN output with these bytes (signed only by the signed lock)')
    g.add_argument('--op-return-text', help='an OP_RETURN output with this UTF-8 text')
    s.add_argument('--allow-large', action='store_true', help=f'OP_RETURN data over {C.RELAY_DATA} bytes')
    s.add_argument('--password-file', help='read the password from this file instead of typing it')
    s.add_argument('--out', help='write the spend\'s hex here instead of printing it')
    s.set_defaults(fn=cmd_spend)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == '__main__':
    sys.exit(main())
