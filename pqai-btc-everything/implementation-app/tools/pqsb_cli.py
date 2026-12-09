#!/usr/bin/env python3
"""tools/pqsb_cli.py: a spend of PQSB step by step in the terminal, the same steps as tools/pqsb_app.py:

    1. the mode          SegWit PQSB (P2WSH, standard) or Legacy PQSB (nonstandard, sent to a miner)
    2. the network       mainnet, or regtest, where a node of its own pays the vault and mines from a wallet of play coins
    3. the hardware      for the time to sign: a measured machine, or this one, measured now if you like
    4. the level         every level of the mode with its expected time on that hardware
    5. setup secrets     LOCK.json in a folder of its own, mode 600: the secrets of the vault
    6. fund PQSB vault   SegWit: pay the vault's own address; Legacy: pay its deposit address, then the funding
                         transaction is built from that payment
    7. spend PQSB        searched, checked by the model and the consensus library, and written

    python3 tools/pqsb_cli.py                         asks each step in turn
    python3 tools/pqsb_cli.py --regtest               the same on regtest (--mainnet: on mainnet), without asking
    python3 tools/pqsb_cli.py --hide-spent            lists only the vaults not yet spent (--show setup,funded,spent picks)
    python3 tools/pqsb_cli.py --folder ~/pqsb/x       picks up the lock in that folder where it stopped
    python3 tools/pqsb_cli.py --self-test             both modes on a throwaway regtest node (needs BITCOIN_BIN)

It runs the repository's own commands (python3 -m qsb2 ...) and shows what they print. The folder is laid out as the
page lays it out, so a lock begun in one can be finished in the other. It checks local vault files and
reaches the network only if you ask it to fetch your payment from mempool.space.
"""
import argparse
import math
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pqsb_app as A  # noqa: E402   the page's helpers: files, estimates, checks of a payment
from pqsb_app import estimates, solver, txm  # noqa: E402

NAMES = {'segwit': 'SegWit PQSB', 'legacy': 'Legacy PQSB'}
NET = {'main': 'mainnet', 'regtest': 'regtest'}
SLIPSTREAM = 'https://slipstream.mara.com/'          # a miner's service that takes nonstandard transactions


class Quit(Exception):
    pass


# ---------------------------------------------------------------- the terminal
def say(text=''):
    print(text, flush=True)


def ask(key, text, default=None, choices=None, check=None):
    """One answer: from the keyboard, or from ANSWERS in the self-test. Empty takes the default. `choices` limits it,
    `check` turns it into the value or raises ValueError with what to fix."""
    while True:
        prompt = f'{text}' + (f' [{default}]' if default not in (None, '') else '') + ': '
        if ANSWERS is not None:
            got = ANSWERS(key); say(prompt + str(got))
        else:
            try: got = input(prompt).strip()
            except EOFError: raise Quit()
        if got in ('q', 'quit'): raise Quit()
        got = got or (default if default is not None else '')
        try:
            if choices and got not in choices: raise ValueError(f'one of {", ".join(choices)}')
            return check(got) if check else got
        except ValueError as e:
            say(f'  {e}')
            if ANSWERS is not None: raise


def need(good, value, why):
    if not good: raise ValueError(why)
    return value


def yes(key, text, default='y'):
    return ask(key, text + ' (y/n)', default, ['y', 'n']) == 'y'


def run(args, env=None):
    """python3 -m qsb2 ARGS, its output shown as it comes; (exit code, stdout lines)."""
    say('$ python3 -m qsb2 ' + ' '.join(str(a) for a in args))
    p = subprocess.Popen([sys.executable, '-u', '-m', 'qsb2'] + [str(a) for a in args], cwd=A.ROOT,
                         env=dict(os.environ, **(env or {})), stdout=subprocess.PIPE, text=True)
    out = []
    for line in p.stdout:
        line = line.rstrip('\n'); out.append(line)
        if not A.NOISE.search(line): say('  ' + A.short(line))
    return p.wait(), out


def table(rows, heads):
    w = [max(len(str(x)) for x in col) for col in zip(heads, *rows)]
    for r in [heads] + rows:
        say('  ' + '  '.join(str(x).ljust(w[i]) if i < 2 else str(x).rjust(w[i]) for i, x in enumerate(r)))


# ---------------------------------------------------------------- the steps
def pick_mode():
    say('\n1. The mode')
    say('  1  SegWit PQSB: sent to the mempool. Any wallet pays its P2WSH address, and its spend is standard: any')
    say('     node relays it. Levels 64 to 95 bits.')
    say('  2  Legacy PQSB: sent to a miner. Higher levels, 92 to 140 bits, but both transactions are nonstandard: they')
    say(f'     skip the mempool and go to a miner directly, such as MARA Slipstream ({SLIPSTREAM}).')
    return {'1': 'segwit', '2': 'legacy'}[ask('mode', 'Mode', '1', ['1', '2'])]


def pick_hardware(mode):
    say('\n3. The hardware, for the time to sign')
    keys = [k for k, _ in A.hardware_choices()]
    for i, (k, label) in enumerate(A.hardware_choices(), 1):
        say(f'  {i}  {label}')
    say(f'  m  measure this machine now: the search the spend will use, for about {A.MEASURE_SECONDS} seconds')
    got = ask('hardware', 'Hardware', '1', [str(i) for i in range(1, len(keys) + 1)] + ['m'])
    if got == 'm':
        measure(mode)
        return 'auto'
    return keys[int(got) - 1]


def measure(mode):
    s = solver.default_solver()
    try: args = A.measure_args(mode)
    except ValueError as e: say(f'  {e}'); return
    if mode == 'segwit':
        code, out = run(args)
        got = [float(m.group(1).replace(',', '')) for m in map(A.P2WSH_RATE_LINE.match, out) if m]
        if code == 0 and got: A.MEASURED[mode] = dict(rates=got[0], build=A.measured_build(out, os.path.basename(s)))
    else:
        code, out = run(args)
        got = {m.group(1): float((m.group(3) or m.group(2)).replace(',', '')) for m in map(A.RATE_LINE.match, out) if m}
        if code == 0 and len(got) == 4:
            A.MEASURED[mode] = dict(rates=[got[k] for k in ('nonce', 'subset 1', 'subset 2', 'subset 3')],
                                    build=os.path.basename(s) if s else 'Python on every core')
    if mode not in A.MEASURED: say('  The measurement did not finish; the estimates keep the machine your build stands for.')


def pick_level(mode, hw):
    say('\n4. The security level')
    say('  The classical forgery work, in bits: a forger who holds the openings of one spend succeeds with chance at')
    say('  most 2^-level a try. A higher level takes more tries to sign.')
    t = A.estimates_table(mode)
    _, src = A.rates_of(hw, mode)
    ref = [k for k in ('rtx5090', 'm3') if k != hw]
    heads = ['level', 'expected tries', 'this machine' if hw == 'auto' else estimates.HARDWARE[hw]['name']] + [estimates.HARDWARE[k]['name'] for k in ref]
    table([[f'{r["level"]} bits', f'2^{r["log2_tries"]:.2f}', r['when'][hw] or '?'] + [r['when'][k] for k in ref]
           for r in t['rows']], heads)
    if hw == 'auto': say(f'  This machine: {src}.')
    say('  These times are averages, not guarantees. The search is a matter of luck: a single spend can finish much')
    say('  sooner or take much longer. About half finish within 70% of the time shown, and about one in twenty take')
    say('  three times as long or more.')
    level = ask('level', 'Level', A.DEFAULT_LEVEL[mode], A.LEVELS[mode])
    if mode == 'segwit' and int(level) < 80 and not regtest():
        say('  Levels under 80 bits suit a first try. For real value, choose 80 bits or more.')
    return level


def make_lock(mode, level):
    say(f'\n5. Setup secrets: {NAMES[mode]} at level {level}, on {NET[A.STATE["network"]]}')
    folder = ask('folder', 'Folder for this vault (one folder a vault)', A.next_vault(),
                 check=lambda f: os.path.abspath(os.path.expanduser(f)))
    if os.path.exists(A.path('lock', folder)):
        kind = A.kind_at(folder)
        k = kind[:2] if kind else None
        if k != (mode, level): raise ValueError(f'{folder} already holds a vault{f" of {NAMES[k[0]]} at level {k[1]}" if k else ""}')
        if kind[2] != A.STATE['network'] or A.lock_network(folder) != A.STATE['network']:
            raise ValueError('the existing vault belongs to a different network')
        problem = A.vault_problem(folder)           # its lock must be the lock of its address or funding: nothing to pay else
        if problem: raise ValueError(f'{folder}: {problem}')
        A.STATE['folder'] = folder
        say(f'  {A.path("lock")} is there already: going on with it.'); return
    held = A.vault_files(folder)
    if held:                                        # new secrets beside an earlier vault's address or funding: never
        raise ValueError(f'{folder} holds files of a vault ({", ".join(held)}) without its LOCK.json: new secrets are not '
                         'made beside them. Restore the file from your backup, or choose another folder.')
    A.need_verifier()
    A.STATE['folder'] = folder
    say('  LOCK.json holds the secrets. Back up the folder before you fund the vault: without LOCK.json the coins cannot')
    say('  be spent. Never share it.')
    if not yes('make', 'Set up the secrets now?'): raise Quit()
    os.makedirs(folder, exist_ok=True)
    code, out = run([{'segwit': 'p2wsh', 'legacy': 'legacy'}[mode], 'new', A.path('lock'), '--level', level,
                     '--network', A.STATE['network']])
    if code != 0: raise ValueError('the secrets were not set up')
    A.write_file('kind', f'{mode} {level} {A.STATE["network"]}')
    if mode == 'segwit':
        addr = next((l.split(':', 1)[1].strip() for l in out if l.startswith('fund once:')), '')
        A.write_file('address', addr)


def payment(key, addr_name, to=None):
    """The payment's transaction: from the regtest node's wallet when it runs, else txid, then its hex pasted, or fetched
    from mempool.space on mainnet."""
    if A.NODE and to:
        sats = ask('node_sats', 'Amount to pay from the regtest wallet, sats', '100000', check=lambda v: A.amount(v, 'amount'))
        txid = A.NODE.call('sendtoaddress', to, round(sats / 1e8, 8)); A.NODE.call('generatetoaddress', 1, A.NODE.addr)
        raw = A.NODE.call('gettransaction', txid)['hex']
        say(f'  Paid {sats:,} sats from the regtest wallet: {txid}, mined in block {A.NODE.call("getblockcount")}.')
        return raw, A._parse(raw, txid)
    txid = ask(key + '_txid', 'Your payment\'s txid, from your wallet', check=lambda v: need(A.TXID.match(v), v, 'That is not a txid: a txid is 64 hex characters.')).lower()
    how = 'p'
    if A.STATE['network'] == 'main':
        how = ask(key + '_how', 'Find the payment at mempool.space, which sends it the txid (f), or paste its raw transaction (p)', 'f', ['f', 'p'])
    raw = A.api_fetch({'txid': txid})['hex'] if how == 'f' else ask(key + '_hex', 'Its raw transaction, hex')
    t = A._parse(raw, txid)
    return raw, t


def fund(mode):
    say('\n6. Fund PQSB vault')
    if read('funding'):
        say(f'  {A.path("funding")} is there already: going on with it.'); return
    A.awaits_change()                               # made for another vault's change: it takes no payment
    level = A.STATE['level']
    if mode == 'segwit':
        addr, vb = A.vault_address(), A.spend_vbytes(mode, level)
        if not addr: raise ValueError(A.vault_problem() or ('this vault\'s lock has its spend already: it takes no more payments' if A.lock_spent() else 'this vault has no address yet'))
        if A.NODE:
            say('  The regtest wallet pays the vault\'s address and mines the payment:\n')
        else:
            say('  This is the address of your PQSB vault: fund it to make your bitcoin quantum safe. Send one payment only: a')
            say('  vault holds one payment and is spent once. Any amount works above the spend\'s fee, which is taken from it:')
            say(f'  about {vb:,} vB, so {2 * vb:,} sats at 2 sat/vB.\n')
        say(f'    {addr}\n')
        while True:
            try:
                raw, t = payment('pay', 'the vault\'s address', addr)
                try: vout, sats = A._paying(t, addr, 'the vault\'s address', False)
                except A.Confirm as e:                     # paid more than once: one output is spent, the others given up
                    if not yes(e.key, '  ' + str(e).replace('\n\n', '\n  '), 'n'): raise ValueError('Enter the payment again.')
                    vout, sats = A._paying(t, addr, 'the vault\'s address', e.value)
                break
            except ValueError as e:
                say(f'  {e}')
                if ANSWERS is not None: raise
        A.write_file('funding', raw); A.write_file('outpoint', f'{t.txid()}:{vout} {sats}')
        say(f'  Funding taken: {t.txid()}:{vout}, {sats:,} sats. ' + ('Mined by the regtest node: go on to the spend.' if A.NODE else
            'Mine a block on your regtest node before the spend: bitcoin-cli -regtest -generate 1' if regtest() else
            'The spend can be built now, but it is valid only once this payment is mined.'))
        return
    deposit = A.api_deposit({})['address']         # from its key, checked: not a saved line
    fv, sv = A.funding_vbytes(level), A.spend_vbytes(mode, level)
    say('  A wallet cannot pay the vault\'s 10 kB bare script, so pay this deposit address instead, one payment for this')
    say('  vault only; its key is DEPOSIT.key.json in the folder: back it up too.')
    say('  After your payment, Legacy PQSB takes two transactions, both sent to a miner: the funding transaction, about')
    say(f'  {fv:,} vB, and the spend, about {sv:,} vB. At 2 sat/vB their fees are about {2 * fv:,} and {2 * sv:,} sats, {2 * (fv + sv):,} sats')
    say(f'  in all, taken from the coin you deposit. Deposit at least {2 * fv + 10_000:,} sats at that rate: the funding\'s fee and')
    say('  the 10,000 sats the vault must hold.\n')
    say(f'    {deposit}\n')
    while True:
        try:
            raw, t = payment('deposit', 'the deposit address', deposit)
            vout, sats = A._paying(t, deposit, 'the deposit address')
            vb = A.funding_vbytes(A.STATE['level'])
            rate = ask('fund_fee', f'Fee for the funding transaction, sat/vB (about {vb:,} vB)', '2', check=lambda v: A.rate(v, 'fee'))
            fee = math.ceil(rate * vb)
            if A.fee_slip(fee, rate, sats) and not yes('high_fee', f'That is a fee of {fee:,} sats ({rate:g} sat/vB), out of {sats:,}: a fee is usually a few sat/vB. Use it?', 'n'):
                raise ValueError('Enter the payment and the fee again.')
            if sats - fee < 10_000: raise ValueError(f'The payment of {sats:,} sats leaves {sats - fee:,} after a fee of {fee:,}: too little to put in the vault, which must hold at least 10,000 sats.')
            break
        except ValueError as e:
            say(f'  {e}')
            if ANSWERS is not None: raise
    A.write_file('prev', raw)
    code, out = run(['legacy', 'fundtx', A.path('lock'), '--input', f'{t.txid()}:{vout}', '--input-sats', sats,
                     '--value', sats - fee, '--change', deposit, '--fee', fee, '--key', A.path('deposit_key'),
                     '--prev', A.path('prev')])
    line = out[0].strip() if out else ''
    if code != 0 or not A.HEX.match(line): raise ValueError('the funding transaction was not built')
    A.write_file('funding', line)
    if A.NODE:
        A.api_node_mine({'what': 'funding'})
        say(f'  {A.path("funding")}: the funding transaction, mined by the regtest node in block {A.NODE.call("getblockcount")}.')
    elif regtest():
        say(f'  {A.path("funding")}: the funding transaction. It is nonstandard, so mine it in a block of your regtest node:')
        say(f'  bitcoin-cli -regtest generateblock $(bitcoin-cli -regtest getnewaddress) "[\\"$(cat {A.path("funding")})\\"]"')
    else:
        say(f'  {A.path("funding")}: the funding transaction. It is nonstandard: copy the hex in that file and submit it')
        say(f'  to a miner directly, such as MARA Slipstream ({SLIPSTREAM}). The spend is valid only once it is mined.')


def spend(mode, level, hw):
    say('\n7. Spend PQSB')
    if read('spend'): return sent(mode, False)
    r, src = A.rates_of(hw, mode)
    if r is not None:
        t = estimates.when(estimates.seconds(mode, A.lock_of(mode, level, A.earlier_open()), r))
        say(f'  The search takes {"" if t.startswith("under") else "about "}{t} on average: it can finish much sooner or take much longer.')
    agreed = False
    if mode == 'segwit':
        op, sats = read('outpoint').split()
        paid = (A._parse(read('funding'), op.split(':')[0]), A.vault_address(), 'the vault\'s address')
        if not paid[1]: raise ValueError(A.vault_problem() or 'this vault has no address')
        try: A._paying(*paid, False, int(op.split(':')[1]))
        except A.Confirm as e:                      # a funding that pays the address more than once, not asked about yet
            if not yes(e.key, '  ' + str(e).replace('\n\n', '\n  '), 'n'): raise ValueError('no spend was built')
            A._paying(*paid, e.value, int(op.split(':')[1]))
    else:
        try: fid, vout = A.legacy_lock_out(read('funding'), False)
        except A.Confirm as e:                      # a funding that pays the lock more than once, not asked about yet
            if not yes(e.key, '  ' + str(e).replace('\n\n', '\n  '), 'n'): raise ValueError('no spend was built')
            fid, vout = A.legacy_lock_out(read('funding'), e.value); agreed = e.value

    def fee_rate(v):
        r = A.rate(v, 'fee')
        if mode == 'segwit' and r < 1: raise ValueError(A.RELAY_FLOOR)
        return r
    plan = None
    while not plan:                                 # the addresses and the fee, asked again until they hold together
        rows, change = recipients(mode)
        vb = A.spend_vbytes(mode, level, [x['to'] for x in rows], change)
        b = dict(outputs=rows, change=change, one_output_ok=agreed)
        rt = ask('spend_fee', f'Fee, sat/vB (about {vb:,} vB paying {"these addresses" if len(rows) > 1 or change else "this address"})',
                 '2', check=fee_rate)
        try: plan = asked_plan(b, rt)
        except A.FieldError as e:
            say(f'  {e} Enter the addresses and the fee again.')
            if ANSWERS is not None: raise ValueError(str(e)) from None
    for (t, v), row in zip(plan['rows'], rows):
        say(f'  {v:,} sats to {t}' + ('' if row['sats'] else ', the rest'))
    say(f'  a fee of {plan["fee"]:,} sats' + (f', and the rest, {plan["rest"]:,} sats, to a new vault, as change' if change else ''))
    if mode == 'segwit':
        child = (A.change_vault(A.STATE['folder']) or make_change_vault(level)) if change else None
        tos = plan['tos'] + ([A.vault_address(child)] if child else [])
        args = ['p2wsh', 'spend', A.path('lock'), '--outpoint', op, '--amount', sats] + [x for t in tos for x in ('--to', t)] + \
            ['--fee', plan['fee'], '--funding', A.path('funding')]
    else:
        args = ['legacy', 'spend', A.path('lock'), '--funding', A.path('funding'), '--to', plan['tos'][0], '--fee', plan['fee'],
                '--outpoint', f'{fid}:{vout}']
    code, _ = run(args)
    if code != 0 or not read('spend'): raise ValueError('no spend was written')
    say(f'\n  {A.path("spend")}: the spend, built and not sent yet.')
    A.settle_change(A.STATE['folder'])
    ch = A.change_info()
    if ch: say(f'  The change, {ch["sats"]:,} sats, goes to {ch["name"]}, a new vault: this spend is its funding. Once it is mined, '
               f'run this again and choose {ch["name"]} to spend the change.')
    sent(mode, True)


def recipients(mode):
    """The addresses to pay, rows of {to, sats}, sats '' for the one that takes the rest; and whether the rest goes to a
    new vault, as change. Legacy PQSB pays one address: its solver has room for one output only."""
    node = A.NODE.addr if A.NODE else None
    if mode == 'legacy':
        to = ask('to', 'Pay to (an address of yours' + ('; the default is one of the regtest wallet)' if node else ')'), node, check=A.pay_to)
        return [dict(to=to, sats='')], False
    say('  A spend pays one address or several, each an amount. The vault is spent whole: the rest goes to one of the')
    say('  addresses, or to a new vault, as change, never back to this one.')
    rows = []
    while True:
        i = len(rows)
        to = ask('to' if i == 0 else f'to_{i}', f'Address {i + 1} to pay' + ('; the default is one of the regtest wallet' if node and i == 0 else ''),
                 node if i == 0 else None, check=A.pay_to)
        sats = ask('sats' if i == 0 else f'sats_{i}', 'Its amount, sats (Enter: all the rest, after the fee)', '',
                   check=lambda v: str(A.amount(v.replace(',', ''), 'amount')) if v else '')
        rows.append(dict(to=to, sats=sats))
        if not sats: return rows, False
        if i + 1 >= A.MAX_OUTPUTS: return rows, True
        if ask(f'then_{i}', 'Another address (a), or the rest to a new vault, as change (c)', 'c', ['a', 'c']) == 'c': return rows, True


def asked_plan(b, rt):
    """A.spend_plan with its questions asked here, a fee or a change that looks like a slip; None when one is declined,
    so that the addresses and the fee are asked again."""
    while True:
        try: return A.spend_plan(b, rt)
        except A.Confirm as e:
            if not yes(e.key, '  ' + str(e), 'n'):
                if ANSWERS is not None: raise ValueError(f'declined: {e}') from None
                return None
            b[e.key] = e.value


def make_change_vault(level):
    """A new vault for the change of the open vault's spend, made now: its address is one of the spend's outputs."""
    parent, net, clevel = A.STATE['folder'], A.STATE['network'], A.change_level(level)
    child = A.next_vault()
    say(f'  The change goes to a new vault with secrets of its own, made now: {child}, SegWit PQSB at level {clevel}.')
    os.makedirs(child)
    code, out = run(['p2wsh', 'new', A.path('lock', child), '--level', clevel, '--network', net])
    if code != 0 or not A.keep_change_vault(parent, child, clevel, net, out):
        raise ValueError('the change vault was not made sound: nothing was signed')
    return child


def mined_text(what, r, mode):
    """mempool.space's answer on the vault's funding or spend (A.tx_status), in words."""
    if r['state'] == 'mined': return f'Mined in block {r["height"]:,}.' if r.get('height') else 'Mined.'
    if r['state'] == 'mempool': return f'Not mined yet: mempool.space has seen the {what}, and it waits for a block.'
    if r['state'] == 'unseen':
        return (f'Not mined yet: mempool.space does not show the {what}. A nonstandard transaction shows there only once it is mined: '
                'submit its hex to a miner, then wait for a block.' if mode == 'legacy' else
                f'Not mined yet: mempool.space does not know the {what}. Check that it was sent.')
    return f'The check did not work: {r.get("why")}. See in a block explorer whether the {what} is mined.'


def funding_mined(mode):
    """Mainnet, before the spend: whether the funding is mined, asked of mempool.space as often as wanted. Going on
    without the check is allowed: the spend can be built at any time, and is valid once the funding is mined."""
    what = 'payment' if mode == 'segwit' else 'funding transaction'
    while True:
        got = ask('funding_mined', f'Check that the {what} is mined, which sends its txid to mempool.space (c), or go on to the spend without the check (g)', 'c', ['c', 'g'])
        if got == 'g': return
        r = A.api_funding_status({})
        say('  ' + mined_text(what, r, mode))
        if r['state'] == 'mined': return


def sent(mode, fresh):
    """Once the spend is built: sending it, and whether it is mined. fresh: built in this run."""
    m = A.spend_mined()
    if m:
        say(f'  This vault is spent: its spend {m["txid"]} is mined' + (f' in block {m["height"]:,}' if m['height'] else '') + '.'); return
    if not fresh: say(f'  {A.path("spend")}: the spend is built already, and not known to be mined. A vault is spent once.')
    if A.NODE and yes('mine_spend', 'Send it to the regtest node and mine it?' if mode == 'segwit' else 'Mine it on the regtest node?'):
        txid = A.api_node_mine({'what': 'spend'})['txid']
        conf = A.NODE.call('getrawtransaction', txid, True, A.NODE.call('getbestblockhash'))['confirmations']
        say(f'  {txid}: ' + ('accepted by the mempool under the default relay rules, then mined' if mode == 'segwit' else
            'mined straight into a block (nonstandard)') + f', block {A.NODE.call("getblockcount")}, {conf} confirmation.')
        say('  This vault is spent.')
    elif regtest():
        say(f'  Send it to your regtest node and mine a block: bitcoin-cli -regtest sendrawtransaction $(cat {A.path("spend")}),'
            ' then bitcoin-cli -regtest -generate 1' if mode == 'segwit' else
            '  It is nonstandard, so mine it in a block of your regtest node, once the funding is mined:\n'
            f'  bitcoin-cli -regtest generateblock $(bitcoin-cli -regtest getnewaddress) "[\\"$(cat {A.path("spend")})\\"]"')
    else:
        if mode == 'segwit':
            say(f'  Broadcast it: paste the hex in that file into a broadcast page, such as {A.PUSH_PAGES[0]}, or run')
            say(f'  bitcoin-cli sendrawtransaction $(cat {A.path("spend")}) on a node of yours.')
        else:
            say('  It is nonstandard: copy the hex in that file and submit it to a miner directly, once the funding is mined,')
            say(f'  such as MARA Slipstream ({SLIPSTREAM}).')
        if fresh: say('  Run this again and choose this vault to check that the spend is mined.')
        elif yes('spend_mined', 'Check that the spend is mined, which sends its txid to mempool.space?'):
            r = A.api_spend_status({})
            say('  ' + mined_text('spend', r, mode) + (' This vault is spent.' if r['state'] == 'mined' else ''))


def read(name):
    return A.read_text(name)


def regtest():
    return A.STATE['network'] == 'regtest'


def pick_network(preset=None):
    say('\n2. The network')
    if preset:
        A.STATE['network'] = preset; say(f'  {NET[preset].capitalize()}, from the command line.'); return
    say('  1  Mainnet: real coins.')
    say('  2  Regtest: a private test network with play coins. A regtest node of this tool can pay and mine for you.')
    A.STATE['network'] = {'1': 'main', '2': 'regtest'}[ask('network', 'Network', '1', ['1', '2'])]


def bitcoin_bin():
    """The folder that holds bitcoind: BITCOIN_BIN, or the folder of the last run, or asked and kept for the next run."""
    if os.environ.get('BITCOIN_BIN'): return os.environ['BITCOIN_BIN']
    last = str(A.saved().get('bitcoin_bin') or '')
    if A.check.binary_in(last, 'bitcoind'):
        say(f'  Bitcoin Core folder: {last}, kept from the last run.'); return last
    got = ask('bitcoin_bin', 'Bitcoin Core folder, which holds bitcoind',
              check=lambda f: need(A.check.binary_in(os.path.expanduser(f), 'bitcoind'), os.path.expanduser(f), 'no bitcoind there'))
    A.remember(bitcoin_bin=got)
    return got


def offer_node():
    """Regtest: this tool's own regtest node, with a wallet of play coins that pays the vault and mines its transactions.
    It keeps its chain and wallet in .regtest-node in the vaults folder, and stops when the tool stops."""
    if A.NODE or not yes('node', 'Start a regtest node with a wallet of play coins that pays and mines for you?'): return
    A.STATE['bitcoin_bin'] = bitcoin_bin()
    try: A.api_node({'start': True})
    except ValueError as e:
        say(f'  No regtest node: {e}. Going on without it: pay and mine by hand.'); return
    if not A.NODE.owned: say('  The page runs this folder\'s regtest node already: using it, and leaving it running.')
    say(f'  Regtest node running: block {A.NODE.call("getblockcount")}, wallet {A.NODE.call("getbalance"):,} BTC of play coins'
        f' (its chain and wallet are kept in {A.NODE.dir}).')


STATUS = {'setup': 'secrets set up', 'funded': 'funded', 'built': 'spend built', 'spent': 'spent'}
SHOW = set(STATUS.values())                     # which vaults the list shows, by where they stand: --show, --hide-spent


def pick_vault():
    """The vaults in the vaults folder that SHOW lets through: the folder of one to go on with, or None for a new vault."""
    every = A.vaults()
    for v in every:                                 # said, never offered: nothing can be done with it
        if v['status'] == 'damaged': say(f"\n{v['path']} cannot be used. {v['problem']}")
    every = [v for v in every if v['status'] != 'damaged']
    vs = [v for v in every if v['status'] in SHOW]
    hidden = len(every) - len(vs)
    if not vs:
        if hidden: say(f'\n{hidden} vault{"s" if hidden > 1 else ""} in {A.STATE["home"]}, none of them shown: starting a new vault.')
        return None
    say(f'\nYour vaults, in {A.STATE["home"]}' + (f' ({hidden} more hidden by --show or --hide-spent)' if hidden else '') + ':')
    rows = [[str(i), '(vaults folder)' if v['name'] == '.' else v['name'], f"{NAMES[v['mode']]}, {v['level']} bits, {NET[v['network']]}" + (', earlier lock' if v.get('lock') in ('pins', 'plain') else '') + (f", change of {v['change_from']}" if v.get('change_from') else ''),
             f"{v['sats']:,} sats" if v['sats'] else '', v['status']] for i, v in enumerate(vs, 1)]
    w = [max(len(r[c]) for r in rows) for c in range(5)]
    for r in rows:
        say(f'  {r[0].rjust(w[0])}  {r[1].ljust(w[1])}  {r[2].ljust(w[2])}  {r[3].rjust(w[3])}  {r[4]}')
    say('  Each payment requires a new set of secrets to maintain maximum security. Generate a new vault for each new transaction.')
    got = ask('vault', 'A number to go on with that vault, or n for a new one', 'n', ['n'] + [str(i) for i in range(1, len(vs) + 1)])
    return None if got == 'n' else vs[int(got) - 1]['path']


def wizard(folder=None, network=None):
    say('Practical Quantum Safe Bitcoin: spend Bitcoin from your own hardware, quantum safe!')
    say('Note: This software is experimental and should not be used for large transfers.\n'
        '      Secrets are stored in plaintext in this demo.\n')
    say('Step by step. Enter takes the value in brackets; q quits. Run it again to go on where it stopped.')
    if not folder: folder = pick_vault()
    if folder:                                                  # pick up a lock where it stopped
        folder = os.path.abspath(os.path.expanduser(folder))
        k = A.kind_at(folder)
        if not k: raise ValueError(f'{folder} holds no vault made by this tool or the page')
        mode, level, stored_net = k
        if stored_net != A.lock_network(folder) or (network and network != stored_net):
            raise ValueError('the existing vault belongs to a different network')
        problem = A.vault_problem(folder)
        if problem: raise ValueError(f'{folder}: {problem}')
        A.STATE.update(folder=folder, mode=mode, level=level, network=stored_net)
        say(f'\n{A.STATE["folder"]}: {NAMES[mode]} at level {level}, on {NET[A.STATE["network"]]}.')
        if A.lock_kind(folder) in ('pins', 'plain'):
            say(f'  This vault holds SegWit PQSB\'s {A.LOCK_WORDS[A.lock_kind(folder)][4:]}. It is funded and spent as before, and the')
            say('  times shown are that lock\'s. A new vault gets the lock with tags, which takes fewer tries to sign.')
        hw = 'auto'
    else:
        mode = pick_mode(); A.STATE['mode'] = mode
        pick_network(network)
        hw = pick_hardware(mode)
        level = pick_level(mode, hw); A.STATE['level'] = level
        make_lock(mode, level)
    if A.lock_spent() and not read('spend'):         # a lock that has its spend, in a folder without the spend's file
        got = A.vault_checked()
        say('\nThis vault\'s lock has its spend already, and a vault is spent once: do not pay it again.')
        if got['spend_hex']: say(f'Its spend, {got["spent_by"]}, as LOCK.json keeps it:\n\n{got["spend_hex"]}\n')
        return
    if regtest() and not read('mined'): offer_node()
    fund(mode)
    if not regtest() and not read('spend'): funding_mined(mode)
    spend(mode, level, hw)
    say('\n' + ('Done: this vault is spent.' if read('mined') else 'The spend is built: the vault is spent once it is sent and mined.')
        + ' Each payment requires a new set of secrets: run it again and press Enter for a new vault.')


ANSWERS = None


# ---------------------------------------------------------------- the self-test, on regtest
def self_test(segwit_level='64', legacy_level='124'):
    """Both modes through the wizard with scripted answers, on a throwaway regtest node: the payment made by the node
    when the wizard asks for it, the spend mined, and a second run on the folder finding the spend there."""
    global ANSWERS
    from qsb2 import check
    if not os.environ.get('BITCOIN_BIN'): sys.exit('--self-test needs BITCOIN_BIN')
    A.SETTINGS = None                              # the test keeps nothing for the next run
    failed = []

    def ok(name, good, detail=''):
        say(f"  {'ok  ' if good else 'FAIL'} {name}" + (f'   [{detail}]' if detail else ''))
        if not good: failed.append(name)

    A.STATE['home'] = tempfile.mkdtemp(prefix='pqsb-cli-vaults-')
    node = check.Node(port=18799)                  # not the port of the tool's own regtest node
    try:
        for mode, level in (('segwit', segwit_level), ('legacy', legacy_level)):
            folder = tempfile.mkdtemp(prefix=f'pqsb-cli-{mode}-', dir=A.STATE['home'])
            paid = {}

            def pay(addr, btc):
                if 'hex' not in paid:
                    pid = node.call('sendtoaddress', addr, btc); node.call('generatetoaddress', 1, node.addr)
                    paid.update(txid=pid, hex=node.call('gettransaction', pid)['hex'])
                return paid

            script = {'vault': 'n', 'mode': {'segwit': '1', 'legacy': '2'}[mode], 'hardware': 'm', 'level': level, 'network': '2', 'node': 'n',
                      'folder': folder, 'make': 'y', 'fund_fee': '2', 'spend_fee': '2', 'to': node.call('getnewaddress'), 'sats': '',
                      'pay_txid': lambda: pay(read('address'), 0.001)['txid'], 'pay_hex': lambda: paid['hex'],
                      'deposit_txid': lambda: pay(read('deposit'), 0.003)['txid'], 'deposit_hex': lambda: paid['hex']}
            ANSWERS = lambda key: (lambda v: v() if callable(v) else v)(script[key])  # noqa: E731
            say(f'\n=== {NAMES[mode]} at level {level}, in {folder}')
            wizard()
            if os.name == 'posix':
                ok('lock file mode 600', os.stat(A.path('lock')).st_mode & 0o777 == 0o600)
            else:
                say('  skip POSIX file mode check on this platform')
            ok(f'{mode}: the lock made and this machine measured', os.path.isfile(A.path('lock')) and mode in A.MEASURED, f'{A.MEASURED.get(mode, {}).get("build")}')
            if mode == 'legacy':
                node.call('generateblock', node.addr, [read('funding')])
            raw = read('spend')
            ok(f'{mode}: the spend written', bool(raw))
            if mode == 'segwit':
                ok('segwit: the spend passes the mempool under the default relay rules', node.call('testmempoolaccept', [raw])[0]['allowed'])
                node.call('sendrawtransaction', raw); blk = node.call('generatetoaddress', 1, node.addr)[0]
            else:
                blk = node.call('generateblock', node.addr, [raw])['hash']
            txid = txm.parse_tx(bytes.fromhex(raw)).txid()
            ok(f'{mode}: the spend is mined', node.call('getrawtransaction', txid, True, blk)['confirmations'] == 1, txid)
            vs = A.vaults(); pick = str([v['path'] for v in vs].index(folder) + 1)
            ok(f'{mode}: the vault in the list of vaults, its spend built, on regtest', any(v['path'] == folder and v['status'] == 'spend built'
               and v['network'] == 'regtest' for v in vs), f'{len(vs)} vaults')
            ANSWERS = lambda key: {'vault': pick, 'node': 'n'}[key] if key in ('vault', 'node') else (_ for _ in ()).throw(AssertionError(f'asked {key}'))  # noqa: E731
            wizard()
            ok(f'{mode}: chosen again from the list, it picks up the vault and asks only whether to start the node', True)

        # the tool's own regtest node pays the vault and mines its transactions
        for mode, level in (('segwit', segwit_level), ('legacy', legacy_level)):
            folder = os.path.join(A.STATE['home'], f'node-{mode}')
            script = {'vault': 'n', 'mode': {'segwit': '1', 'legacy': '2'}[mode], 'network': '2', 'hardware': '1', 'level': level,
                      'folder': folder, 'make': 'y', 'node': 'y', 'node_sats': '300000', 'fund_fee': '2',
                      'to': node.call('getnewaddress'), 'sats': '', 'spend_fee': '2', 'mine_spend': 'y'}
            ANSWERS = lambda key: script[key]  # noqa: E731
            say(f'\n=== {NAMES[mode]} at level {level}, paid and mined by the regtest node, in {folder}')
            wizard()
            txid = txm.parse_tx(bytes.fromhex(read('spend'))).txid() if read('spend') else ''
            conf = A.NODE.call('getrawtransaction', txid, True, A.NODE.call('getbestblockhash'))['confirmations'] if A.NODE and txid else 0
            ok(f'{mode}: paid from the regtest wallet, and the spend sent and mined by the node', conf == 1, txid)
            ok(f'{mode}: the vault is spent in the list of vaults', any(v['path'] == folder and v['status'] == 'spent' for v in A.vaults()))

        # an amount to one address and the rest to a new vault, as change; then the change vault, chosen from the list
        folder = os.path.join(A.STATE['home'], 'node-change')
        script = {'vault': 'n', 'mode': '1', 'network': '2', 'hardware': '1', 'level': segwit_level, 'folder': folder, 'make': 'y',
                  'node': 'y', 'node_sats': '300000', 'to': node.call('getnewaddress'), 'sats': '120000', 'then_0': 'c',
                  'spend_fee': '2', 'mine_spend': 'y'}
        ANSWERS = lambda key: script[key]  # noqa: E731
        say(f'\n=== {NAMES["segwit"]} at level {segwit_level}: one address and change to a new vault, in {folder}')
        wizard()
        t = txm.parse_tx(bytes.fromhex(read('spend'))) if read('spend') else None
        ch = A.change_info()
        ok('segwit: the address paid its amount and the rest sent to a new vault, its funding', bool(t) and t.outputs[0][0] == 120_000
           and bool(ch) and ch['funded'] and len(t.outputs) == 2, ch)
        if ch:
            vs = [v for v in A.vaults() if v['status'] in SHOW and v['status'] != 'damaged']
            pick = str([v['name'] for v in vs].index(ch['name']) + 1)
            script = {'vault': pick, 'to': node.call('getnewaddress'), 'sats': '', 'spend_fee': '2', 'mine_spend': 'y'}
            say(f'\n=== the change vault, {ch["name"]}, spent in its turn')
            wizard()
            ok('segwit: the change vault spent and mined in its turn', bool(A.spend_mined()))
    finally:
        A.stop_node(); node.stop(); ANSWERS = None
    say(f'\n{len(failed)} failed')
    return 1 if failed else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__.split('\n')[0])
    ap.add_argument('--folder', help='go on with the vault in this folder')
    ap.add_argument('--home', default=os.path.expanduser('~/pqsb'), help='the folder that holds your vaults (default ~/pqsb)')
    ap.add_argument('--show', default='setup,funded,built,spent', help='which vaults to list, by where they stand: a comma list of '
                    'setup, funded, built (the spend is built, not known to be mined) and spent (default all four)')
    ap.add_argument('--hide-spent', action='store_true', help='list only vaults not yet spent')
    net = ap.add_mutually_exclusive_group()
    net.add_argument('--regtest', dest='network', action='store_const', const='regtest', help='on regtest, without asking')
    net.add_argument('--mainnet', dest='network', action='store_const', const='main', help='on mainnet, without asking')
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--segwit-level', default='64', choices=A.LEVELS['segwit'], help='the self-test\'s SegWit PQSB level')
    ap.add_argument('--legacy-level', default='124', choices=A.LEVELS['legacy'], help='the self-test\'s Legacy PQSB level')
    a = ap.parse_args()
    if a.self_test: sys.exit(self_test(a.segwit_level, a.legacy_level))
    A.STATE['home'] = os.path.abspath(os.path.expanduser(a.home))
    want = {w.strip() for w in a.show.split(',') if w.strip()}
    if want - set(STATUS): ap.error(f'--show: a comma list of {", ".join(STATUS)}')
    SHOW.clear(); SHOW.update(STATUS[w] for w in want if not (a.hide_spent and w == 'spent'))
    try:
        wizard(a.folder, a.network)
    except Quit:
        lock = os.path.exists(A.path('lock'))
        say(f'\nStopped.' + (f' Run it again with --folder {A.STATE["folder"]} to go on where it stopped.' if lock else ''))
    except (ValueError, KeyboardInterrupt) as e:
        say(f'\nStopped: {e}' if str(e) else '\nStopped.'); sys.exit(1)
    except RuntimeError as e:                                   # the regtest node refused a call
        say(f'\nStopped: the regtest node refused it: {e}'); sys.exit(1)
    except OSError as e:                                        # the regtest node did not answer: the page stopped it?
        say(f'\nStopped: the regtest node did not answer ({e}). Run it again to go on where it stopped.'); sys.exit(1)


if __name__ == '__main__':
    main()
