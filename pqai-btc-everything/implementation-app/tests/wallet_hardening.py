"""Run with python3 tests/wallet_hardening.py. Uses only dummy vaults and synthetic transactions."""
import io
import json
import math
import multiprocessing
import os
import sys
import tempfile
import threading
import time
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, call, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from qsb2 import cli
from tools import pqsb_app as app, pqsb_cli as wizard


class DummyTx:
    def txid(self): return 'a' * 64
    def serialize(self): return b'dummy signed transaction'


def hold_signer(lock, entered, release):
    def build(args, data):
        entered.set()
        if not release.wait(10): raise RuntimeError('test timed out')
        return DummyTx()
    cli._sign_once(SimpleNamespace(file=lock), build)


def crash_before_publish(lock):
    write = cli._atomic_private_write
    def interrupted(path, text):
        if path == cli._spend_path(lock): os._exit(73)
        write(path, text)
    with patch.object(cli, '_atomic_private_write', interrupted):
        cli._sign_once(SimpleNamespace(file=lock), lambda *_: DummyTx())


class SpendTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.lock = Path(tmp.name) / 'LOCK.json'
        self.lock.write_text('{"spent_by":null}')
        self.out = self.lock.with_name('LOCK.spend.hex')
        self.args = SimpleNamespace(file=str(self.lock))
        self.ctx = multiprocessing.get_context('spawn')

    def test_competing_processes_cannot_enter_either_signer(self):
        entered, release = self.ctx.Event(), self.ctx.Event()
        child = self.ctx.Process(target=hold_signer, args=(str(self.lock), entered, release))
        child.start()
        try:
            self.assertTrue(entered.wait(10))
            for command in (cli.cmd_legacy_spend, cli.cmd_p2wsh_spend):
                with self.assertRaisesRegex(SystemExit, 'reserve'):
                    command(self.args)
        finally:
            release.set()
            child.join(15)
        self.assertEqual(child.exitcode, 0)
        self.assertEqual(self.out.read_text().strip(), DummyTx().serialize().hex())

    def test_interrupted_publication_restores_the_original_bytes(self):
        child = self.ctx.Process(target=crash_before_publish, args=(str(self.lock),))
        child.start()
        child.join(15)
        self.assertEqual(child.exitcode, 73)
        self.assertFalse(self.out.exists())
        self.assertEqual(json.loads(self.lock.read_text())['spent_by'], DummyTx().txid())
        with self.assertRaisesRegex(SystemExit, 'restored'):
            cli._sign_once(self.args, lambda *_: self.fail('signed again'))
        self.assertEqual(self.out.read_text().strip(), DummyTx().serialize().hex())
        with self.assertRaisesRegex(SystemExit, 'already has a spend'):
            cli.cmd_p2wsh_spend(self.args)

    def test_existing_legacy_output_or_marker_refuses_even_if_force_requested(self):
        self.args.force = True
        self.out.write_text('original')
        with self.assertRaisesRegex(SystemExit, 'already exists'):
            cli.cmd_legacy_spend(self.args)
        self.assertEqual(self.out.read_text(), 'original')
        self.out.unlink()
        self.lock.write_text('{"spent_by":"old"}')
        with self.assertRaisesRegex(SystemExit, 'already has a spend'):
            cli.cmd_legacy_spend(self.args)

    def test_mainnet_missing_verifier_refuses_both_modes_before_signing(self):
        self.lock.write_text('{"network":"main","spent_by":null}')
        self.args.funding = 'funding.hex'
        with patch.object(cli.check, 'VERIFIER', str(self.lock.with_name('missing-verifier'))):
            for command in (cli.cmd_legacy_spend, cli.cmd_p2wsh_spend):
                with self.assertRaisesRegex(SystemExit, 'verifier'):
                    command(self.args)
        self.assertIsNone(json.loads(self.lock.read_text())['spent_by'])
        self.assertFalse(self.out.exists())

    def test_rejected_build_can_be_retried(self):
        with self.assertRaisesRegex(ValueError, 'fee'):
            cli._sign_once(self.args, Mock(side_effect=ValueError('fee')))
        self.assertFalse(self.out.exists())
        cli._sign_once(self.args, lambda *_: DummyTx())
        self.assertTrue(self.out.is_file())


class BusyFileTests(unittest.TestCase):
    """Windows refuses a rename onto a file another program holds open: the write waits for it to let go."""
    def test_a_busy_file_is_tried_again(self):
        calls = []
        def move():
            calls.append(1)
            if len(calls) < 4: raise PermissionError(13, 'in use')
            return 'moved'
        self.assertEqual(cli._retry_busy(move, wait=5, pause=0.001), 'moved')
        self.assertEqual(len(calls), 4)

    def test_a_file_that_stays_busy_fails_after_the_wait(self):
        started = time.monotonic()
        with self.assertRaises(PermissionError):
            cli._retry_busy(Mock(side_effect=PermissionError(13, 'in use')), wait=0.2, pause=0.01)
        self.assertGreaterEqual(time.monotonic() - started, 0.2)

    def test_another_error_is_not_waited_for(self):
        move = Mock(side_effect=FileNotFoundError(2, 'gone'))
        with self.assertRaises(FileNotFoundError):
            cli._retry_busy(move, wait=5, pause=0.01)
        move.assert_called_once()

    def test_a_write_waits_for_a_reader_to_let_go(self):
        # On Windows the open file below refuses the rename until it is closed; elsewhere the rename goes through at once.
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / 'LOCK.json'
            target.write_text('old')
            opened, done = threading.Event(), threading.Event()
            def reader():
                with open(target) as f:
                    f.read(); opened.set(); time.sleep(0.6)
                done.set()
            t = threading.Thread(target=reader)
            t.start()
            try:
                self.assertTrue(opened.wait(5))
                cli._atomic_private_write(str(target), 'new')
                if os.name == 'nt': self.assertTrue(done.is_set(), 'the rename went through while the file was held')
            finally:
                t.join()
            self.assertEqual(target.read_text(), 'new')
            self.assertEqual([p.name for p in Path(tmp).iterdir()], ['LOCK.json'])


class WalletTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.a, self.b = (Path(tmp.name) / v for v in ('A', 'B'))
        self.a.mkdir()
        self.b.mkdir()
        state = patch.dict(app.STATE, home=tmp.name, folder=str(self.a), network='main', mode='segwit', level='80')
        state.start()
        self.addCleanup(state.stop)
        app.LOCK_SEEN.clear(); app.KIND_KEPT.clear(); app.VAULT_SEEN.clear(); app.VAULT_NOW.clear()

    def test_mainnet_vault_is_not_made_without_the_verifier(self):
        with patch.object(app.check, 'VERIFIER', str(self.a / 'missing-verifier')), patch.object(app, 'run_job') as queue:
            with self.assertRaisesRegex(ValueError, 'verifier'):
                app.api_new({})
            queue.assert_not_called()
            app.STATE['network'] = 'regtest'                 # a regtest vault needs none
            app.api_new({})
            queue.assert_called_once()

    def test_wizard_checks_existing_network_before_reusing_folder(self):
        (self.b / app.FILES['lock']).write_text(json.dumps(app.MODES['legacy'].to_json(app.LOCKS['legacy'].level(92), 'regtest')))
        for metadata in ('legacy 92 regtest', 'legacy 92'):
            (self.b / app.FILES['kind']).write_text(metadata)
            self.assertEqual(app.kind_at(str(self.b)), ('legacy', '92', 'regtest'))
            with patch.object(wizard, 'A', app), patch.object(wizard, 'say'), patch.object(wizard, 'ask', return_value=str(self.b)):
                with self.assertRaisesRegex(ValueError, 'network'):
                    wizard.make_lock('legacy', '92')
                self.assertEqual(app.STATE['folder'], str(self.a))
                with patch.dict(app.STATE, network='regtest'):
                    wizard.make_lock('legacy', '92')
                    self.assertEqual(app.STATE['folder'], str(self.b))
                with self.assertRaisesRegex(ValueError, 'network'):
                    wizard.wizard(str(self.b), network='main')
            app.STATE['folder'] = str(self.a)

    def older_vault(self, lock='{"network":"regtest"}'):
        (self.a / app.FILES['kind']).write_text('segwit 80\n')              # a record of an older version: no network
        if lock is not None: (self.a / app.FILES['lock']).write_text(lock)
        app.STATE.update(network='regtest')
        return self.a / app.FILES['kind']

    def test_older_record_gets_its_network_once_and_the_lock_is_not_read_again(self):
        kind = self.older_vault()
        os.utime(kind, ns=(1_600_000_000 * 10**9, 1_600_000_000 * 10**9))
        self.assertEqual(app.kind_at(str(self.a)), ('segwit', '80', 'regtest'))
        self.assertEqual(kind.read_text(), 'segwit 80 regtest\n')
        self.assertEqual(kind.stat().st_mtime_ns, 1_600_000_000 * 10**9)   # the vault keeps its place in the list
        self.assertEqual(sorted(p.name for p in self.a.iterdir()), sorted([app.FILES['kind'], app.FILES['lock']]))
        with patch.object(app, 'lock_network', side_effect=AssertionError('the secrets file was opened again')):
            for _ in range(3):
                self.assertEqual(app.kind_at(str(self.a)), ('segwit', '80', 'regtest'))
                self.assertEqual([v['network'] for v in app.vaults()], ['regtest'])
                self.assertEqual(app.state()['folder_kind'], ('segwit', '80'))

    def damage(self, record, lock):
        for p in self.a.iterdir(): p.unlink()
        (self.a / app.FILES['kind']).write_text(record + '\n')
        if lock is not None: (self.a / app.FILES['lock']).write_text(lock)
        (self.a / app.FILES['address']).write_text('bcrt1qexampleaddressexampleaddressexampleaddr\n')
        (self.a / app.FILES['spend']).write_text('00\n')
        app.STATE.update(network='regtest')

    def test_damaged_vault_is_said_on_the_page_shows_no_address_and_no_step_runs_in_it(self):
        cases = [(record, lock) for record in ('segwit 80', 'segwit 80 regtest') for lock in (None, '{"netw', '{"network":"signet"}', '[]')]
        cases.append(('segwit 80 main', '{"network":"regtest"}'))          # the record and the lock disagree
        steps = [fn for fn in app.ROUTES.values() if fn not in app.VAULT_FREE]
        self.assertIn(app.api_node_mine, steps); self.assertIn(app.api_spend_status, steps); self.assertIn(app.api_new, steps)
        for record, lock in cases:
            with self.subTest(record=record, lock=lock):
                self.damage(record, lock)
                before = sorted(p.name for p in self.a.iterdir())
                s = app.state()                                             # the page's status call: answered, not an error
                self.assertIn('must not be paid', s['problem'])
                self.assertEqual((s['address'], s['deposit']), ('', ''))    # nothing on the page to send bitcoin to
                with patch.object(app, 'run_job') as queue, patch.object(app.check, 'require_verifier'), \
                        patch.object(app, 'tx_status', return_value={'state': 'mined', 'height': 5}) as asked, \
                        patch.object(app, 'NODE', Mock()) as node:
                    for step in steps:                                      # every step of a vault, the mined marks too
                        with self.assertRaisesRegex(ValueError, 'must not be paid', msg=step.__name__):
                            app.dispatch(step, {'what': 'spend'})
                    with self.assertRaisesRegex(ValueError, 'must not be paid'):   # nor its settings changed
                        app.dispatch(app.api_settings, dict(home=app.STATE['home'], folder=str(self.a), mode='segwit',
                                                            level='80', network='regtest'))
                    queue.assert_not_called(); asked.assert_not_called(); self.assertEqual(node.mock_calls, [])
                self.assertEqual(sorted(p.name for p in self.a.iterdir()), before)   # no mined mark, no new file
                self.assertEqual((self.a / app.FILES['kind']).read_text(), record + '\n')
                listed = [v for v in app.vaults() if v['name'] == 'A']
                if lock is None or len(record.split()) == 2:                # told without opening each vault's secrets
                    self.assertEqual([(v['status'], 'must not be paid' in v['problem']) for v in listed], [('damaged', True)])
        app.dispatch(app.api_vault, {'new': True})                          # and the way out: another vault
        self.assertNotEqual(app.STATE['folder'], str(self.a))
        self.assertEqual(app.state()['problem'], '')

    def test_no_new_secrets_beside_an_earlier_vaults_files(self):
        kind = self.older_vault()
        (self.a / app.FILES['address']).write_text('bcrt1qoriginal\n'); (self.a / app.FILES['funding']).write_text('00\n')
        self.assertEqual(app.kind_at(str(self.a)), ('segwit', '80', 'regtest'))      # the record now names its network
        self.assertEqual(kind.read_text(), 'segwit 80 regtest\n')
        (self.a / app.FILES['lock']).unlink()                               # and then the secrets go missing
        self.assertIn('is missing', app.state()['problem'])
        with patch.object(app, 'run_job') as queue, patch.object(app.check, 'require_verifier'):
            with self.assertRaisesRegex(ValueError, 'must not be paid'):
                app.dispatch(app.api_new, {})
            for left in (('kind', 'address', 'funding'), ('address', 'funding'), ('funding',), ('spend',), ('deposit_key',)):
                for p in self.a.iterdir(): p.unlink()
                for name in left: (self.a / app.FILES[name]).write_text('segwit 80 regtest\n' if name == 'kind' else '00\n')
                with self.subTest(left=left), self.assertRaisesRegex(ValueError, 'new secrets are not made beside them'):
                    app.api_new({})                                          # the step itself refuses, record or none
                with self.subTest(left=left, by='wizard'), patch.object(wizard, 'A', app), patch.object(wizard, 'say'), \
                        patch.object(wizard, 'ask', return_value=str(self.a)), patch.object(wizard, 'yes', return_value=True), \
                        patch.object(wizard, 'run') as ran:
                    with self.assertRaisesRegex(ValueError, 'must not be paid|new secrets are not made beside them'):
                        wizard.make_lock('segwit', '80')
                    ran.assert_not_called()
            queue.assert_not_called()
        self.assertFalse((self.a / app.FILES['lock']).exists())

    def test_no_new_lock_beside_an_earlier_spend(self):
        lock = self.a / 'LOCK.json'
        (self.a / 'LOCK.spend.hex').write_text('00\n')
        with self.assertRaisesRegex(SystemExit, 'spend of an earlier lock'):
            cli._write_secret(str(lock), {'network': 'regtest'})
        self.assertFalse(lock.exists())

    def test_a_damaged_vault_is_listed_not_opened_at_start_and_not_offered_in_the_terminal(self):
        app.STATE.update(network='regtest')
        (self.a / app.FILES['kind']).write_text('segwit 80\n')              # the only vault, its lock gone before the start
        app.open_latest()
        self.assertEqual(app.STATE['folder'], app.next_vault())             # a new vault is opened, not the damaged one
        s = app.state()
        self.assertEqual([(v['name'], v['status'], v['network']) for v in s['vaults']], [('A', 'damaged', None)])
        self.assertEqual(s['problem'], '')
        app.dispatch(app.api_vault, {'name': 'A'})                          # opened from the list, it says what is wrong
        s = app.state()
        self.assertEqual((s['settings']['folder'], s['settings']['network']), (str(self.a), 'regtest'))
        self.assertIn('is missing', s['problem'])
        said = []
        with patch.object(wizard, 'A', app), patch.object(wizard, 'say', said.append), patch.object(wizard, 'ask') as ask:
            self.assertIsNone(wizard.pick_vault())
            ask.assert_not_called()
            with self.assertRaisesRegex(ValueError, 'must not be paid'):
                wizard.wizard(str(self.a))
        self.assertTrue(any('cannot be used' in line and 'is missing' in line for line in said))

    def vault(self, folder, mode='segwit', network='regtest'):
        """A vault as the builder leaves it after its first step: real secrets, the record, and the SegWit address."""
        from qsb2 import tx as txm
        level = {'segwit': '64', 'legacy': '92'}[mode]
        lock = app.LOCKS[mode].level(int(level))
        folder.mkdir(exist_ok=True)
        (folder / app.FILES['lock']).write_text(json.dumps(app.MODES[mode].to_json(lock, network)))
        (folder / app.FILES['kind']).write_text(f'{mode} {level} {network}\n')
        if mode == 'segwit': (folder / app.FILES['address']).write_text(txm.p2wsh_address(network, lock.script) + '\n')
        app.STATE.update(folder=str(folder), mode=mode, level=level, network=network)
        return lock

    def spent(self, folder, txid='77', vout=0):
        """A spend in the folder, as its file only: (the transaction)."""
        from qsb2 import tx as txm
        t = txm.Tx(2, 0); t.inputs.append(txm.Input(txid * 32, vout)); t.outputs.append((5_000, b'\x51'))
        (folder / app.FILES['spend']).write_text(t.serialize().hex() + '\n')
        return t

    def funding(self, folder, script, *sats, txid='11'):
        from qsb2 import tx as txm
        t = txm.Tx(2, 0); t.inputs.append(txm.Input(txid * 32, 0)); t.outputs += [(v, script) for v in sats]
        (folder / app.FILES['funding']).write_text(t.serialize().hex() + '\n')
        return t

    def test_a_sound_vault_has_no_problem_and_its_secrets_file_is_opened_once(self):
        self.assertEqual(app.state()['problem'], '')                        # no vault in the folder yet
        self.vault(self.a, network='main')
        with patch.object(app, '_vault_check', wraps=app._vault_check) as opened:
            for _ in range(4):
                s = app.state()
                self.assertEqual((s['problem'], s['folder_kind']), ('', ('segwit', '64')))
                self.assertTrue(s['address'].startswith('bc1q'))
                self.assertEqual([v['status'] for v in s['vaults']], ['secrets set up'])
            self.assertEqual(opened.call_count, 1)
            lock = json.loads((self.a / app.FILES['lock']).read_text()); lock['spent_by'] = 'aa'
            (self.a / app.FILES['lock']).write_text(json.dumps(lock))       # the file changed: looked at once more
            for _ in range(3): self.assertEqual(app.state()['problem'], '')
            self.assertEqual(opened.call_count, 2)

    def test_a_lock_that_cannot_spend_what_the_vault_says_to_pay_is_damage(self):
        from qsb2 import tx as txm
        self.vault(self.a)
        address = (self.a / app.FILES['address']).read_text().strip()
        self.assertEqual(app.state()['address'], address)
        own = (self.a / app.FILES['lock']).read_text()
        other = json.dumps(app.MODES['segwit'].to_json(app.LOCKS['segwit'].level(64), 'regtest'))   # sound, and another's
        legacy = json.dumps(app.MODES['legacy'].to_json(app.LOCKS['legacy'].level(92), 'regtest'))
        for lock, why in ((other, 'is not the lock of this vault\'s address'), ('{"network":"regtest"}', 'does not hold the secrets'),
                          (legacy, 'does not hold the secrets'), (own[:-40], 'cannot be read')):
            with self.subTest(why=why):
                (self.a / app.FILES['lock']).write_text(lock)
                s = app.state()
                self.assertIn(why, s['problem']); self.assertIn('must not be paid', s['problem'])
                self.assertEqual(s['address'], '')                          # the address those secrets cannot spend is not shown
                self.assertEqual([v['status'] for v in s['vaults']], ['damaged'])   # and the list says the same
                with patch.object(app, 'run_job') as queue:
                    with self.assertRaisesRegex(ValueError, 'must not be paid'):
                        app.dispatch(app.api_lock_paid, {'hex': '00'})
                    queue.assert_not_called()
                app.open_latest()                                           # nor is it the vault opened at the start
                self.assertNotEqual(app.STATE['folder'], str(self.a))
                app.STATE.update(folder=str(self.a))
        (self.a / app.FILES['lock']).write_text(own)                        # the right file back: sound again
        s = app.state()
        self.assertEqual((s['problem'], s['address'], [v['status'] for v in s['vaults']]), ('', address, ['secrets set up']))
        lock = self.vault(self.b, 'legacy')                                 # Legacy: the lock its funding transaction pays
        self.funding(self.b, lock.script, 50_000)
        self.assertEqual(app.state()['problem'], '')
        self.funding(self.b, app.LOCKS['legacy'].level(92).script, 50_000)
        self.assertIn('is not the lock that this vault\'s funding transaction pays', app.state()['problem'])

    def spend(self, **more):
        from qsb2 import tx as txm
        try: return app.dispatch(app.api_spend, dict(to=txm.segwit_address('regtest', 0, bytes(20)), fee_rate=2, **more))
        except app.Confirm as e: return e

    def test_a_funding_put_in_the_folder_is_asked_about_before_its_spend(self):
        lock = self.vault(self.a, 'legacy')
        t = self.funding(self.a, lock.script, 12_000, 60_000)               # by hand: no question was ever asked for it
        consent = self.a / app.FILES['one_output']
        with patch.object(app, 'run_job') as queue:
            got = self.spend()
            self.assertEqual(getattr(got, 'key', None), 'one_output_ok')
            self.assertIn('give up the other 12,000 sats', str(got))
            queue.assert_not_called(); self.assertFalse(consent.exists())
            self.assertEqual(got.value, f'{t.txid()}:1')
            self.spend(one_output_ok=got.value)                             # agreed: signed for output 1, and the answer kept
            self.assertEqual(queue.call_args.args[1][-2:], ['--outpoint', f'{t.txid()}:1'])   # the signer is told which
            self.assertEqual(consent.read_text().strip(), f'{t.txid()}:1')
            queue.reset_mock(); self.spend()                                # the same transaction: not asked again
            queue.assert_called_once()
            self.assertEqual([v['sats'] for v in app.vaults()], [60_000])   # and the list shows the coin the spend takes
            other = self.funding(self.a, lock.script, 30_000, 20_000, txid='22')   # another transaction: asked again
            queue.reset_mock(); got = self.spend()
            self.assertEqual(getattr(got, 'key', None), 'one_output_ok'); self.assertIn('output 0, the largest', str(got))
            queue.assert_not_called()
            self.assertEqual(consent.read_text().strip(), f'{t.txid()}:1')
            (self.a / app.FILES['funding']).unlink(); consent.unlink()
            with self.assertRaises(app.Confirm):                            # through the funding step: asked there,
                app.dispatch(app.api_funding, {'hex': other.serialize().hex()})
            app.dispatch(app.api_funding, {'hex': other.serialize().hex(), 'one_output_ok': f'{other.txid()}:0'})
            self.assertEqual(consent.read_text().strip(), f'{other.txid()}:0')
            self.spend(); queue.assert_called_once()                        # and not a second time at the spend
            self.assertEqual(queue.call_args.args[1][-2:], ['--outpoint', f'{other.txid()}:0'])

    def test_a_segwit_funding_put_in_the_folder_is_asked_about_before_its_spend(self):
        from qsb2 import tx as txm
        self.vault(self.a)
        spk = txm.script_of_address((self.a / app.FILES['address']).read_text().strip(), 'regtest')
        t = self.funding(self.a, spk, 12_000, 60_000)
        (self.a / app.FILES['outpoint']).write_text(f'{t.txid()}:0 12000\n')   # by hand, and the smaller output at that
        with patch.object(app, 'run_job') as queue:
            got = self.spend()
            self.assertEqual(getattr(got, 'key', None), 'one_output_ok')
            self.assertIn('spend output 0 and the other 60,000 sats stay locked', str(got)); self.assertNotIn('the largest', str(got))
            queue.assert_not_called()
            self.spend(one_output_ok=True); queue.assert_not_called()       # a bare yes names no output: asked again
            self.spend(one_output_ok=got.value); queue.assert_called_once()
            self.assertIn(f'{t.txid()}:0', queue.call_args.args[1])
            queue.reset_mock(); self.spend(); queue.assert_called_once()    # kept: not asked again
            (self.a / app.FILES['outpoint']).write_text(f'{t.txid()}:5 12000\n')
            with self.assertRaisesRegex(ValueError, 'does not name an output'): self.spend()   # an outpoint of nothing: damage

    def test_the_status_call_writes_nothing_into_a_damaged_vault(self):
        from qsb2 import tx as txm
        self.vault(self.a)
        t = txm.Tx(2, 0); t.inputs.append(txm.Input('11' * 32, 0)); t.outputs.append((5_000, b'\x51'))
        (self.a / app.FILES['spend']).write_text(t.serialize().hex() + '\n')
        node = Mock(); node.call.side_effect = lambda m, *a: {'gettxout': {'confirmations': 1}, 'getblockcount': 7}.get(m)
        with patch.object(app, 'NODE', node), tempfile.TemporaryDirectory() as sound:   # a sound vault does get its mark
            for p in self.a.iterdir(): (Path(sound) / p.name).write_bytes(p.read_bytes())
            with patch.dict(app.STATE, folder=sound):
                self.assertEqual(app.state()['spend_mined'], {'txid': t.txid(), 'height': 7})
                self.assertTrue((Path(sound) / app.FILES['mined']).exists())
        (self.a / app.FILES['lock']).write_text('{"netw')
        before = {p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in self.a.iterdir()}
        with patch.object(app, 'NODE', node):
            for _ in range(3):
                s = app.state()
                self.assertIn('must not be paid', s['problem']); self.assertIsNone(s['spend_mined'])
        self.assertEqual({p.name: (p.stat().st_mtime_ns, p.read_bytes()) for p in self.a.iterdir()}, before)

    def test_an_older_record_that_cannot_be_rewritten_leaves_no_files_and_is_not_tried_again(self):
        kind = self.older_vault()
        names = sorted(p.name for p in self.a.iterdir())
        with patch.object(app.os, 'replace', side_effect=PermissionError(13, 'read-only')) as replace:
            for _ in range(3): self.assertEqual(app.kind_at(str(self.a)), ('segwit', '80', 'regtest'))
            self.assertEqual(replace.call_count, 1)
        self.assertEqual(sorted(p.name for p in self.a.iterdir()), names)
        app.KIND_KEPT.clear()
        kind.chmod(0o444)                                                   # read-only, as Windows marks a file
        try:
            for _ in range(3): self.assertEqual(app.kind_at(str(self.a)), ('segwit', '80', 'regtest'))
            self.assertEqual(sorted(p.name for p in self.a.iterdir()), names)
        finally:
            kind.chmod(0o644)

    def test_status_call_answers_an_error_it_did_not_foresee(self):
        from http.client import HTTPConnection
        server = app.ThreadingHTTPServer(('127.0.0.1', 0), app.Handler)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            conn = HTTPConnection(*server.server_address, timeout=5)
            with patch.object(app, 'state', side_effect=RuntimeError('unforeseen')):
                conn.request('GET', '/api/state', headers={'X-Token': app.TOKEN})
                with conn.getresponse() as res:
                    self.assertEqual(res.status, 500)
                    self.assertEqual(json.loads(res.read()), {'error': 'RuntimeError: unforeseen'})
            conn.request('GET', '/api/state', headers={'X-Token': app.TOKEN})
            with conn.getresponse() as res:
                self.assertEqual(res.status, 200)
                self.assertEqual(json.loads(res.read())['problem'], '')
            conn.close()
        finally:
            server.shutdown()
            thread.join()
            server.server_close()

    def test_wizard_asks_before_taking_one_of_two_outputs(self):
        from qsb2 import tx as txm
        self.vault(self.a)
        addr = app.vault_address()
        t = txm.Tx(2, 0); t.inputs.append(txm.Input('11' * 32, 0))
        t.outputs += [(40_000, txm.script_of_address(addr, 'regtest')), (90_000, txm.script_of_address(addr, 'regtest'))]
        one = txm.Tx(2, 0); one.inputs.append(txm.Input('22' * 32, 0)); one.outputs.append((50_000, txm.script_of_address(addr, 'regtest')))
        paid = Mock(side_effect=[(t.serialize().hex(), t), (one.serialize().hex(), one)])
        with patch.object(wizard, 'A', app), patch.object(wizard, 'say'), patch.object(wizard, 'payment', paid), \
                patch.object(wizard, 'yes', return_value=False) as asked:
            wizard.fund('segwit')                   # no: the payment is asked for again, and the next one is taken
        self.assertEqual(asked.call_args.args[0], 'one_output_ok')
        self.assertIn('give up the other 40,000 sats', asked.call_args.args[1])
        self.assertEqual(asked.call_args.args[2], 'n')
        self.assertEqual((self.a / app.FILES['outpoint']).read_text().strip(), f'{one.txid()}:0 50000')
        for name in ('funding', 'outpoint'): (self.a / app.FILES[name]).unlink()
        with patch.object(wizard, 'A', app), patch.object(wizard, 'say'), patch.object(wizard, 'payment', return_value=(t.serialize().hex(), t)), \
                patch.object(wizard, 'yes', return_value=True):
            wizard.fund('segwit')                   # yes: the largest output is the vault's coin
        self.assertEqual((self.a / app.FILES['outpoint']).read_text().strip(), f'{t.txid()}:1 90000')

    # ---- an address is shown only as the lock at hand gives it
    def other_address(self):
        from qsb2 import tx as txm
        return txm.p2wsh_address('regtest', app.LOCKS['segwit'].level(64).script)

    def test_a_saved_address_put_in_place_of_the_vaults_own_is_never_shown(self):
        self.vault(self.a)
        saved = self.a / app.FILES['address']
        own, st = saved.read_text().strip(), saved.stat()
        self.assertEqual(app.state()['address'], own)
        other = self.other_address()
        self.assertEqual(len(other), len(own))
        saved.write_text(other + '\n'); os.utime(saved, ns=(st.st_atime_ns, st.st_mtime_ns))    # same size, same time
        for _ in range(2):
            s = app.state()
            self.assertIn('is not the lock of this vault\'s address', s['problem']); self.assertEqual(s['address'], '')
        saved.write_text(own + '\n')
        self.assertEqual((app.state()['problem'], app.state()['address']), ('', own))
        saved.write_text(other + '\n')                 # held by another program while the builder looks, then let go
        opener = open
        def busy(file, *a, **k):
            if str(file) == str(saved): raise PermissionError(13, 'in use', str(file))
            return opener(file, *a, **k)
        with patch('builtins.open', busy):
            s = app.state()
            self.assertIn(app.BUSY, s['problem']); self.assertEqual(s['address'], '')
        s = app.state()                                 # let go: looked at again, not taken as checked
        self.assertIn('is not the lock of this vault\'s address', s['problem']); self.assertEqual(s['address'], '')
        saved.unlink()                                  # no saved line at all: the lock's own address, nothing else
        self.assertEqual((app.state()['problem'], app.state()['address']), ('', own))

    def test_a_lock_put_in_place_of_the_vaults_own_with_its_time_and_size_is_seen(self):
        self.vault(self.a)
        lock = self.a / app.FILES['lock']
        st = lock.stat(); self.assertEqual(app.state()['problem'], '')
        other = json.dumps(app.MODES['segwit'].to_json(app.LOCKS['segwit'].level(64), 'regtest'))
        self.assertEqual(len(other), st.st_size)
        lock.write_text(other); os.utime(lock, ns=(st.st_atime_ns, st.st_mtime_ns))
        s = app.state()
        self.assertIn('is not the lock of this vault\'s address', s['problem']); self.assertEqual(s['address'], '')

    def test_wizard_new_vault_in_a_folder_whose_lock_is_not_its_address_s(self):
        self.vault(self.b)
        (self.b / app.FILES['address']).write_text(self.other_address() + '\n')
        app.STATE.update(folder=str(self.a))
        said = []
        with patch.object(wizard, 'A', app), patch.object(wizard, 'say', said.append), patch.object(wizard, 'ask', return_value=str(self.b)):
            with self.assertRaisesRegex(ValueError, 'is not the lock of this vault\'s address'):
                wizard.make_lock('segwit', '64')
        self.assertEqual(app.STATE['folder'], str(self.a))                  # not gone on with
        app.STATE.update(folder=str(self.b))
        with patch.object(wizard, 'A', app), patch.object(wizard, 'say', said.append), patch.object(wizard, 'payment') as pay:
            with self.assertRaisesRegex(ValueError, 'is not the lock of this vault\'s address'):
                wizard.fund('segwit')                                       # nor would the funding step print an address
            pay.assert_not_called()
        self.assertFalse(any('bcrt1' in str(line) for line in said))

    def test_a_vault_without_its_record_is_damage_and_shows_no_address(self):
        self.vault(self.a)
        (self.a / app.FILES['address']).write_text(self.other_address() + '\n')
        (self.a / app.FILES['kind']).unlink()
        for record in (None, b'\xff\xfe segwit', b'segwit', b'bitcoin 64 regtest', b'segwit 64 testnet'):
            with self.subTest(record=record):
                if record is not None: (self.a / app.FILES['kind']).write_bytes(record)
                s = app.state()
                self.assertIn('its record LOCK.kind.txt is missing or cannot be read', s['problem'])
                self.assertEqual((s['address'], s['deposit'], s['folder_kind']), ('', '', None))
                self.assertEqual([(v['name'], v['status'], v['mode']) for v in s['vaults']], [('A', 'damaged', None)])
                with patch.object(app, 'run_job') as queue:
                    for step in (app.api_lock_paid, app.api_spend, app.api_new):
                        with self.assertRaisesRegex(ValueError, 'must not be paid'): app.dispatch(step, {})
                    queue.assert_not_called()
        app.open_latest(); self.assertNotEqual(app.STATE['folder'], str(self.a))
        app.dispatch(app.api_vault, {'name': 'A'})                          # it opens from the list, to say what is wrong
        self.assertEqual(app.STATE['folder'], str(self.a)); self.assertIn('must not be paid', app.state()['problem'])
        with patch.dict(app.JOB, running=True, kind='new'):                 # while its secrets are being made: no alarm
            (self.a / app.FILES['kind']).unlink()
            self.assertEqual(app.state()['problem'], '')

    def test_an_answer_given_for_one_output_is_not_taken_for_another(self):
        from qsb2 import tx as txm
        self.vault(self.a)
        t = self.funding(self.a, txm.script_of_address(app.vault_address(), 'regtest'), 12_000, 60_000)
        outpoint, consent = self.a / app.FILES['outpoint'], self.a / app.FILES['one_output']
        outpoint.write_text(f'{t.txid()}:1 60000\n')
        with patch.object(app, 'run_job') as queue:
            got = self.spend()                                              # asked: spend 60,000, give up 12,000
            self.assertEqual(got.value, f'{t.txid()}:1'); self.assertIn('give up the other 12,000 sats', str(got))
            outpoint.write_text(f'{t.txid()}:0 12000\n')                    # the vault's output changes while the question is open
            again = self.spend(one_output_ok=got.value)                     # the answer to the first question
            self.assertEqual(getattr(again, 'value', None), f'{t.txid()}:0')   # is not one to this: asked anew,
            self.assertIn('give up the other 60,000 sats', str(again))
            queue.assert_not_called(); self.assertFalse(consent.exists())   # nothing signed, nothing kept
            self.spend(one_output_ok=again.value); queue.assert_called_once()
            self.assertEqual(consent.read_text().strip(), f'{t.txid()}:0')
        lock = self.vault(self.b, 'legacy')                                 # Legacy: the funding changes meanwhile
        first = self.funding(self.b, lock.script, 12_000, 60_000)
        with patch.object(app, 'run_job') as queue:
            got = self.spend()
            second = self.funding(self.b, lock.script, 50_000, 7_000, txid='22')
            again = self.spend(one_output_ok=got.value)
            self.assertEqual((got.value, getattr(again, 'value', None)), (f'{first.txid()}:1', f'{second.txid()}:0'))
            queue.assert_not_called(); self.assertFalse((self.b / app.FILES['one_output']).exists())

    def test_one_vault_that_cannot_be_read_does_not_keep_the_others_from_the_list(self):
        self.vault(self.b); self.vault(self.a)
        (self.b / app.FILES['address']).write_bytes(b'bcrt1q\xff\xfe\x80garbage\n')
        s = app.state()                                                     # the open vault, A, is as sound as before
        self.assertEqual(s['problem'], ''); self.assertTrue(s['address'].startswith('bcrt1q'))
        self.assertEqual(sorted((v['name'], v['status']) for v in s['vaults']), [('A', 'secrets set up'), ('B', 'damaged')])
        app.open_latest(); self.assertEqual(app.STATE['folder'], str(self.a))
        with patch.object(app, 'vault_seen', side_effect=RuntimeError('unforeseen')) as looked:   # and whatever else goes wrong in one
            s = app.state()
            looked.assert_called()
        self.assertEqual(s['problem'], '')
        self.assertEqual(sorted((v['name'], v['status']) for v in s['vaults']), [('A', 'secrets set up'), ('B', 'damaged')])
        for name in ('outpoint', 'funding', 'deposit', 'spend', 'mined', 'kind'):
            (self.b / app.FILES[name]).write_bytes(b'\xff\xfe\x80')
        s = app.state()
        self.assertEqual(s['problem'], '')
        self.assertEqual(sorted((v['name'], v['status']) for v in s['vaults']), [('A', 'secrets set up'), ('B', 'damaged')])
        app.dispatch(app.api_vault, {'name': 'B'}); self.assertIn('must not be paid', app.state()['problem'])

    def test_an_answer_on_its_way_writes_nothing_into_a_vault_damaged_meanwhile(self):
        self.vault(self.a, network='main')
        self.spent(self.a)
        def damaged_meanwhile(txid):
            (self.a / app.FILES['lock']).write_text('{"netw')
            return dict(txid=txid, state='mined', height=101)
        with patch.object(app, 'tx_status', damaged_meanwhile):
            self.assertEqual(app.dispatch(app.api_spend_status, {})['state'], 'mined')
        self.assertFalse((self.a / app.FILES['mined']).exists())
        self.vault(self.b, 'legacy')                                        # and a step's result, the same
        with patch.object(app, 'run_job') as queue:
            app.api_fundtx(dict(coin='11' * 32 + ':0', coin_sats=90_000, value=60_000, fee=3_000, change='bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080'))
            done = queue.call_args.kwargs['done']
            (self.b / app.FILES['lock']).write_text('{"netw')
            done(0, ['0200'])
        self.assertFalse((self.b / app.FILES['unsigned']).exists())

    # ---- what was agreed to is what is signed; a lock that has its spend takes nothing more
    def test_the_signer_refuses_a_funding_that_is_not_the_one_agreed_to(self):
        lock = self.vault(self.a, 'legacy')
        first = self.funding(self.a, lock.script, 12_000, 60_000)
        with patch.object(app, 'run_job') as queue:
            self.spend(one_output_ok=self.spend().value)
        args = [str(a) for a in queue.call_args.args[1]]
        self.assertEqual(args[-2:], ['--outpoint', f'{first.txid()}:1'])
        second = self.funding(self.a, lock.script, 60_000, 12_000, txid='22')    # put in its place before the signer runs
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
        r = subprocess.run([sys.executable, '-m', 'qsb2'] + args + ['--python'], cwd=ROOT, env=env, capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('not the transaction of --outpoint', r.stderr)
        self.assertFalse(json.loads((self.a / app.FILES['lock']).read_text()).get('spent_by'))
        self.assertFalse((self.a / app.FILES['spend']).exists())
        for more, why in ((['--output', '0'], 'name different outputs'), (['--outpoint', 'zz:1'], 'TXID:OUTPUT')):
            r = subprocess.run([sys.executable, '-m', 'qsb2'] + args[:-2] + ['--outpoint', f'{second.txid()}:1'] + more + ['--python'],
                               cwd=ROOT, env=env, capture_output=True, text=True)
            self.assertNotEqual(r.returncode, 0); self.assertIn(why, r.stderr)
        self.assertFalse((self.a / app.FILES['spend']).exists())

    def test_a_lock_that_has_its_spend_takes_no_payment_even_without_the_spends_file(self):
        from qsb2 import tx as txm
        self.vault(self.a)
        address = app.state()['address']
        t = txm.Tx(2, 0); t.inputs.append(txm.Input('77' * 32, 0)); t.outputs.append((5_000, b'\x51'))
        lock = json.loads((self.a / app.FILES['lock']).read_text()); lock.update(spent_by=t.txid(), spend_hex=t.serialize().hex())
        (self.a / app.FILES['lock']).write_text(json.dumps(lock))           # only the lock and the record came back
        s = app.state()
        self.assertEqual((s['problem'], s['address'], s['spend']), ('', '', t.serialize().hex()))
        self.assertEqual([v['status'] for v in s['vaults']], ['spend built'])
        pay = self.funding(self.b if self.b.exists() else self.a, txm.script_of_address(address, 'regtest'), 100_000)
        (self.a / app.FILES['funding']).unlink(missing_ok=True); (self.b / app.FILES['funding']).unlink(missing_ok=True)
        with patch.object(app, 'run_job') as queue, patch.object(app, 'NODE', Mock()) as node:
            for step, body in ((app.api_lock_paid, {'hex': pay.serialize().hex()}), (app.api_node_pay, {'sats': 100_000}),
                               (app.api_spend, {'to': address, 'fee_rate': 2})):
                with self.assertRaisesRegex(ValueError, 'spend is built already', msg=step.__name__): app.dispatch(step, body)
            queue.assert_not_called(); node.call.assert_not_called()
        self.assertFalse((self.a / app.FILES['funding']).exists()); self.assertFalse((self.a / app.FILES['outpoint']).exists())
        said = []
        with patch.object(wizard, 'A', app), patch.object(wizard, 'say', said.append), patch.object(wizard, 'payment') as paid:
            wizard.wizard(str(self.a))                                      # the terminal: no address, the spend as kept
            paid.assert_not_called()
        self.assertFalse(any(address in str(line) for line in said)); self.assertTrue(any(t.serialize().hex() in str(line) for line in said))
        self.vault(self.b, 'legacy')                                        # Legacy: no deposit address for it either
        lock = json.loads((self.b / app.FILES['lock']).read_text()); lock.update(spent_by=t.txid(), spend_hex=t.serialize().hex())
        (self.b / app.FILES['lock']).write_text(json.dumps(lock))
        with self.assertRaisesRegex(ValueError, 'spend is built already'): app.dispatch(app.api_deposit, {})
        self.assertFalse((self.b / app.FILES['deposit_key']).exists())
        self.assertEqual((app.state()['deposit'], app.state()['spend']), ('', t.serialize().hex()))

    def test_a_spend_that_only_the_lock_holds_is_the_spend_for_every_action(self):
        from qsb2 import tx as txm
        for network in ('regtest', 'main'):
            for p in self.a.iterdir(): p.unlink()
            self.vault(self.a, network=network)
            t = self.funding(self.a, txm.script_of_address(app.vault_address(), network), 100_000)
            (self.a / app.FILES['outpoint']).write_text(f'{t.txid()}:0 100000\n')
            spend = txm.Tx(2, 0); spend.inputs.append(txm.Input(t.txid(), 0)); spend.outputs.append((98_000, b'\x51'))
            raw = spend.serialize().hex()
            lock = json.loads((self.a / app.FILES['lock']).read_text()); lock.update(spent_by=spend.txid(), spend_hex=raw)
            (self.a / app.FILES['lock']).write_text(json.dumps(lock))       # the folder came back without LOCK.spend.hex
            mark = self.a / app.FILES['mined']
            s = app.state()
            self.assertEqual((s['problem'], s['spend'], s['address']), ('', raw, ''))
            self.assertEqual([v['status'] for v in s['vaults']], ['spend built'])
            with patch.object(app, 'run_job') as queue:                     # no second signing, as before
                with self.assertRaisesRegex(ValueError, 'spend is built already'):
                    app.dispatch(app.api_spend, {'to': app.txm.segwit_address(network, 0, bytes(20)), 'fee_rate': 2, 'unmined_ok': True})
                queue.assert_not_called()
            if network == 'regtest':                                        # Mine: the bytes the page shows
                node = Mock(); node.addr = 'bcrt1qnode'
                node.call.side_effect = lambda m, *a: {'getrawtransaction': {'confirmations': 1}, 'getblockcount': 9}.get(m)
                with patch.object(app, 'NODE', node), patch.object(app, 'node_log'):
                    got = app.dispatch(app.api_node_mine, {'what': 'spend'})
                self.assertEqual(got, {'txid': spend.txid(), 'height': 9})
                self.assertIn(('sendrawtransaction', raw), [c.args for c in node.call.call_args_list])
                self.assertEqual(mark.read_text().strip(), f'{spend.txid()} 9')
                mark.unlink()
                node = Mock(); node.call.side_effect = lambda m, *a: {'gettxout': {'confirmations': 1}, 'getblockcount': 9}.get(m)
                with patch.object(app, 'NODE', node):                       # and the page's own look at the node
                    self.assertEqual(app.state()['spend_mined'], {'txid': spend.txid(), 'height': 9})
                self.assertEqual(app.state()['problem'], '')
            else:                                                           # the mainnet check: the same spend
                self.assertEqual(app.vault_txids()['spend'], spend.txid())
                with patch.object(app, 'tx_status', return_value={'state': 'mined', 'height': 101}) as asked:
                    self.assertEqual(app.dispatch(app.api_spend_status, {})['state'], 'mined')
                asked.assert_called_once_with(spend.txid())
                self.assertEqual(mark.read_text().strip(), f'{spend.txid()} 101')
                self.assertEqual((app.state()['problem'], [v['status'] for v in app.vaults()]), ('', ['spent']))
            self.assertFalse((self.a / app.FILES['spend']).exists())
            lock['spend_hex'] = self.spent(self.b if False else self.a, '55').serialize().hex(); (self.a / app.FILES['spend']).unlink()
            (self.a / app.FILES['lock']).write_text(json.dumps(lock)); mark.unlink()   # a copy that is not the recorded spend:
            self.assertEqual(app.state()['spend'], '')                      # not shown, and not used
            with patch.object(app, 'NODE', Mock()), self.assertRaisesRegex(ValueError, 'no spend'):
                app.dispatch(app.api_node_mine if network == 'regtest' else app.api_spend_status, {'what': 'spend'})

    def test_legacy_mining_needs_the_funding_file_only_if_the_coin_is_unavailable(self):
        from qsb2 import tx as txm
        lock = self.vault(self.a, 'legacy')
        funding = self.funding(self.a, lock.script, 40_000, 20_000)
        spend = txm.Tx(2, 0)
        spend.inputs.append(txm.Input(funding.txid(), 1))
        spend.outputs.append((18_000, b'\x51'))
        raw = spend.serialize().hex()
        lock_path = self.a / app.FILES['lock']
        record = json.loads(lock_path.read_text())
        record.update(spent_by=spend.txid(), spend_hex=raw)
        lock_path.write_text(json.dumps(record))
        (self.a / app.FILES['funding']).unlink()
        node = Mock()
        node.call.return_value = None
        with patch.object(app, 'NODE', node):
            with self.assertRaisesRegex(ValueError, 'FUND.hex'):
                app.dispatch(app.api_node_mine, {'what': 'spend'})
            self.assertEqual(node.call.call_args_list, [call('gettxout', funding.txid(), 1, False),
                                                        call('gettxout', spend.txid(), 0, False)])
            self.assertFalse((self.a / app.FILES['mined']).exists())

    def test_one_status_answer_reads_the_secrets_file_once(self):
        opener, opened = open, []
        def counting(file, *a, **k):
            if str(file).endswith(app.FILES['lock']): opened.append(str(file))
            return opener(file, *a, **k)
        for mode in ('segwit', 'legacy'):
            for p in self.a.iterdir(): p.unlink()
            lock = self.vault(self.a, mode); self.vault(self.b, mode); app.STATE.update(folder=str(self.a))
            if mode == 'legacy': self.funding(self.a, lock.script, 50_000)
            app.state()                                                     # the other vault of the list is read once, here
            with patch.object(app, 'NODE', Mock()), patch('builtins.open', counting):
                for _ in range(10): self.assertEqual(app.state()['problem'], '')
            self.assertEqual(opened, [str(self.a / app.FILES['lock'])] * 10, mode); opened.clear()

    def test_every_file_of_a_vault_must_be_about_the_lock_in_the_folder(self):
        from qsb2 import tx as txm
        self.vault(self.a)
        spk = txm.script_of_address(app.vault_address(), 'regtest')
        elsewhere = txm.script_of_address(self.other_address(), 'regtest')
        (self.a / app.FILES['address']).unlink()                            # a mixed backup, and no saved address to compare
        t = self.funding(self.a, elsewhere, 300_000)
        (self.a / app.FILES['outpoint']).write_text(f'{t.txid()}:0 300000\n')
        s = app.state()
        self.assertIn('is not the lock that this vault\'s funding transaction pays', s['problem'])
        self.assertEqual([(v['status'], v['sats']) for v in s['vaults']], [('damaged', None)])
        t = self.funding(self.a, spk, 300_000)
        def said(): return app.state()['problem']
        for outpoint, sound in ((f'{t.txid()}:0 300000', True), (f'{t.txid()}:0 300001', False), (f'{t.txid()}:1 300000', False),
                                ('11' * 32 + ':0 300000', False), ('nonsense', False)):
            (self.a / app.FILES['outpoint']).write_text(outpoint + '\n')
            self.assertEqual('does not name an output of FUND.hex that pays this vault' in said(), not sound, outpoint)
            self.assertEqual([(v['status'], v['sats']) for v in app.vaults()], [('funded', 300_000)] if sound else [('damaged', None)])
        (self.a / app.FILES['outpoint']).write_text(f'{t.txid()}:0 300000\n')
        (self.a / app.FILES['funding']).unlink()                            # the outpoint of a transaction that is not there:
        self.assertIn(f'FUND.hex is missing: FUND.outpoint.txt says the vault was funded by transaction {t.txid()}', said())
        self.assertIn('Save that transaction, as hex, as FUND.hex', said())  # said with the way to mend it
        self.assertEqual([(v['status'], v['sats']) for v in app.vaults()], [('damaged', None)])
        self.funding(self.a, spk, 300_000)
        self.spent(self.a, '99')                                            # a spend of something else
        self.assertIn('LOCK.spend.hex does not spend this vault\'s funding', said())
        spend = txm.Tx(2, 0); spend.inputs.append(txm.Input(t.txid(), 0)); spend.outputs.append((290_000, b'\x51'))
        (self.a / app.FILES['spend']).write_text(spend.serialize().hex() + '\n')
        self.assertEqual((said(), [v['status'] for v in app.vaults()]), ('', ['spend built']))
        (self.a / app.FILES['mined']).write_text('22' * 32 + ' 7\n')        # a mined mark of another spend
        self.assertIn('LOCK.spend.mined.txt is not about this vault\'s spend', said())
        (self.a / app.FILES['mined']).write_text(f'{spend.txid()} 7\n')
        self.assertEqual((said(), [v['status'] for v in app.vaults()]), ('', ['spent']))
        lock = json.loads((self.a / app.FILES['lock']).read_text()); lock.update(spent_by='33' * 32)
        (self.a / app.FILES['lock']).write_text(json.dumps(lock))           # the lock recorded another spend than the file
        self.assertIn('is not the spend that this vault\'s lock recorded', said())
        for name, why in (('funding', 'FUND.hex is not a transaction'), ('spend', 'LOCK.spend.hex is not a transaction')):
            for p in self.a.iterdir(): p.unlink()
            self.vault(self.a); (self.a / app.FILES[name]).write_text('zz\n')
            self.assertIn(why, said()); (self.a / app.FILES[name]).unlink()
        legacy = self.vault(self.b, 'legacy')                               # Legacy: the unsigned funding too
        un = txm.Tx(2, 0); un.inputs.append(txm.Input('11' * 32, 0)); un.outputs.append((50_000, app.LOCKS['legacy'].level(92).script))
        (self.b / app.FILES['unsigned']).write_text(un.serialize().hex() + '\n')
        self.assertIn('FUND.unsigned.hex does not pay this vault\'s lock', said())
        un.outputs[0] = (50_000, legacy.script); (self.b / app.FILES['unsigned']).write_text(un.serialize().hex() + '\n')
        self.assertEqual(said(), '')

    def test_the_level_shown_is_the_level_of_the_lock(self):
        self.vault(self.a)
        self.assertEqual((app.state()['problem'], app.state()['folder_kind']), ('', ('segwit', '64')))
        (self.a / app.FILES['kind']).write_text('segwit 95 regtest\n')
        s = app.state()
        self.assertIn('LOCK.kind.txt says 95 bits, and the lock in the folder is one of 64 bits', s['problem'])
        self.assertEqual((s['address'], [v['status'] for v in s['vaults']]), ('', ['damaged']))
        app.open_latest(); self.assertNotEqual(app.STATE['folder'], str(self.a)); app.STATE.update(folder=str(self.a))
        for level in ('XX', '63', '', '9' * 400):
            (self.a / app.FILES['kind']).write_text(f'segwit {level} regtest\n')
            app.VAULT_NOW.clear(); app.VAULT_SEEN.clear()
            s = app.state()                                                 # answered, at the first look too
            self.assertIn('its record LOCK.kind.txt is missing or cannot be read', s['problem'])
            self.assertEqual((s['address'], [v['status'] for v in s['vaults']]), ('', ['damaged']))
        legacy = self.vault(self.b, 'legacy')
        (self.b / app.FILES['kind']).write_text('legacy 124 regtest\n')
        self.assertIn('says 124 bits, and the lock in the folder is one of 92 bits', app.state()['problem'])

    def earlier_vault(self, folder, level='80', network='regtest', lock=None):
        """A SegWit vault as an earlier release left it: the lock with pins, its file, record and address."""
        from qsb2 import p2wsh_pins, tx as txm
        lock = lock or p2wsh_pins.PinLock.level(int(level))
        folder.mkdir(exist_ok=True)
        (folder / app.FILES['lock']).write_text(json.dumps(p2wsh_pins.to_json(lock, network)))
        (folder / app.FILES['kind']).write_text(f'segwit {level} {network}\n')
        (folder / app.FILES['address']).write_text(txm.p2wsh_address(network, lock.script) + '\n')
        app.STATE.update(folder=str(folder), mode='segwit', level=level, network=network)
        return lock

    def test_a_new_segwit_vault_holds_the_lock_with_tags(self):
        from qsb2 import p2wsh_tags
        lock = self.vault(self.a)
        self.assertIsInstance(lock, p2wsh_tags.TagLock)
        self.assertEqual(json.loads((self.a / app.FILES['lock']).read_text())['lock'], 'p2wsh-tags')
        s = app.state()
        self.assertEqual((s['problem'], s['lock_kind'], [v['lock'] for v in s['vaults']]), ('', 'tags', ['tags']))
        self.assertFalse(app.earlier_open())
        self.assertEqual(s['vbytes']['spend'], lock.spend_vsize(bytes(22)))
        app.STATE['hardware'] = 'm3'
        self.assertAlmostEqual(app.state()['estimate']['seconds'], p2wsh_tags.TagLock.level(64).owner_tries() / app.estimates.P2WSH_M3_HYBRID)

    def test_a_vault_of_the_earlier_lock_is_sound_and_keeps_its_own_figures(self):
        from qsb2 import p2wsh_pins, p2wsh_tags, tx as txm
        lock = self.earlier_vault(self.a, network='main')
        app.STATE['hardware'] = 'm3'
        s = app.state()
        self.assertEqual((s['problem'], s['folder_kind'], s['lock_kind']), ('', ('segwit', '80'), 'pins'))
        self.assertEqual(s['address'], txm.p2wsh_address('main', lock.script))             # paid as before
        self.assertEqual([(v['status'], v['lock']) for v in s['vaults']], [('secrets set up', 'pins')])
        self.assertTrue(app.earlier_open())
        old, new = p2wsh_pins.PinLock.level(80), p2wsh_tags.TagLock.level(80)
        self.assertAlmostEqual(s['estimate']['seconds'], old.owner_tries() / app.estimates.P2WSH_M3_HYBRID)   # the earlier lock's tries
        self.assertGreater(s['estimate']['seconds'], 10 * new.owner_tries() / app.estimates.P2WSH_M3_HYBRID)
        self.assertEqual(s['vbytes']['spend'], old.spend_vsize(bytes(22)))                 # and its size: 1,061 vB, not 1,180
        self.assertNotEqual(old.spend_vsize(bytes(22)), new.spend_vsize(bytes(22)))
        row = next(r for r in s['table']['rows'] if r['level'] == '80')
        self.assertAlmostEqual(row['log2_tries'], round(math.log2(old.owner_tries()), 2))
        self.assertEqual([r['level'] for r in s['table']['rows']], app.EARLIER_LEVELS)
        app.api_settings(dict(mode='segwit', network='main', level='80', hardware='m3'))   # its settings are taken as they are
        with self.assertRaisesRegex(ValueError, 'settings are fixed'):
            app.api_settings(dict(mode='segwit', network='main', level='88', hardware='m3'))
        self.funding(self.a, txm.script_of_address(s['address'], 'main'), 70_000)
        (self.a / app.FILES['outpoint']).write_text(f"{'11' * 32}:0 70000\n".replace('11' * 32, txm.parse_tx(bytes.fromhex((self.a / app.FILES['funding']).read_text().strip())).txid()))
        s = app.state()
        self.assertEqual((s['problem'], [(v['status'], v['sats'], v['lock']) for v in s['vaults']]), ('', [('funded', 70_000, 'pins')]))

    def test_the_level_of_an_earlier_vault_is_checked_against_the_earlier_table(self):
        from qsb2 import p2wsh_pins
        self.earlier_vault(self.a, level='64')
        self.assertEqual(app.state()['problem'], '')
        (self.a / app.FILES['kind']).write_text('segwit 95 regtest\n')
        self.assertIn('LOCK.kind.txt says 95 bits, and the lock in the folder is one of 64 bits', app.state()['problem'])
        self.earlier_vault(self.b, level='87')                             # 8 positions and 6 pins: no layout of the lock with tags
        self.assertEqual((app.state()['problem'], app.state()['lock_kind']), ('', 'pins'))
        odd = p2wsh_pins.PinLock.generate((59,) * 6, 40, 2)               # a lock with pins of no level
        self.earlier_vault(self.b, level='80', lock=odd)
        self.assertIn('of no level of this version', app.state()['problem'])

    def test_a_vault_of_the_first_lock_with_no_pins_still_opens(self):
        from qsb2 import p2wsh, tx as txm
        lock = p2wsh.Lock.generate((59,) * 10, 88)
        self.a.mkdir(exist_ok=True)
        (self.a / app.FILES['lock']).write_text(json.dumps(p2wsh.to_json(lock, 'regtest')))
        (self.a / app.FILES['kind']).write_text('segwit 80 regtest\n')
        (self.a / app.FILES['address']).write_text(txm.p2wsh_address('regtest', lock.script) + '\n')
        app.STATE.update(folder=str(self.a), mode='segwit', level='80', network='regtest')
        s = app.state()
        self.assertEqual((s['problem'], s['lock_kind'], s['address']), ('', 'plain', txm.p2wsh_address('regtest', lock.script)))

    def test_a_vault_of_the_first_lock_is_quoted_its_own_size_and_time_not_the_pinned_locks(self):
        from qsb2 import estimates, p2wsh, p2wsh_pins, tx as txm
        lock = p2wsh.Lock.generate()                                       # the first lock's level 80: 10 positions over 90 entries
        self.a.mkdir(exist_ok=True)
        (self.a / app.FILES['lock']).write_text(json.dumps(p2wsh.to_json(lock, 'regtest')))
        (self.a / app.FILES['kind']).write_text('segwit 80 regtest\n')
        (self.a / app.FILES['address']).write_text(txm.p2wsh_address('regtest', lock.script) + '\n')
        app.STATE.update(folder=str(self.a), mode='segwit', level='80', network='regtest', hardware='m3')
        spk = b'\x00\x14' + bytes(20)
        spend = txm.Tx(2, 0); spend.inputs.append(txm.Input('ab' * 32, 0)); spend.outputs.append((1, spk))
        items = [bytes(73)]                                                # a spend of this lock with every item at its longest
        for i in reversed(range(lock.h)): items += [bytes(lock.D[i]), bytes(33), lock.openings[0], bytes(33), b'\x59']
        spend.inputs[0].witness = items + [lock.script]
        pinned = p2wsh_pins.PinLock.level(80)
        self.assertGreater(spend.vsize(), pinned.spend_vsize(spk))         # 1,130 vB against 1,061: the quote that was refused
        s = app.state()
        self.assertEqual((s['problem'], s['lock_kind']), ('', 'plain'))
        self.assertEqual(s['vbytes']['spend'], spend.vsize())
        to = txm.p2wsh_address('regtest', bytes(40))                       # a P2WSH address: 12 bytes of script more
        self.assertEqual(app.api_spend_size(dict(to=to))['vbytes'], spend.vsize() + 12)
        self.assertEqual([r['level'] for r in s['table']['rows']], ['80'])
        self.assertEqual(s['table']['rows'][0]['log2_tries'], round(math.log2(lock.owner_tries()), 2))
        self.assertGreater(s['table']['rows'][0]['log2_tries'], math.log2(pinned.owner_tries()) + 5)
        self.assertAlmostEqual(s['estimate']['seconds'], lock.owner_tries() / estimates.P2WSH_M3_HYBRID, delta=1)
        self.assertGreaterEqual(math.ceil(1 * s['vbytes']['spend']), spend.vsize())   # 1 sat/vB quotes a fee the signer writes

    def test_the_two_kinds_of_segwit_vault_are_listed_side_by_side(self):
        self.earlier_vault(self.a, level='88')
        self.vault(self.b)
        s = app.state()
        self.assertEqual(sorted((v['level'], v['lock'], v['status']) for v in s['vaults']),
                         [('64', 'tags', 'secrets set up'), ('88', 'pins', 'secrets set up')])
        self.assertEqual(s['lock_kind'], 'tags')                           # the open vault is the new one
        self.assertEqual([r['level'] for r in s['table']['rows']], app.LEVELS['segwit'])
        app.api_vault(dict(name=self.a.name))
        s = app.state()
        self.assertEqual((s['lock_kind'], s['settings']['level'], s['problem']), ('pins', '88', ''))

    def test_a_steps_result_is_kept_only_if_it_pays_the_lock_that_is_there_now(self):
        from qsb2 import tx as txm
        lock = self.vault(self.b, 'legacy')
        body = dict(coin='11' * 32 + ':0', coin_sats=90_000, value=60_000, fee=3_000, change='bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080')
        result = txm.Tx(2, 0); result.inputs.append(txm.Input('11' * 32, 0)); result.outputs.append((60_000, lock.script))
        with patch.object(app, 'run_job') as queue:
            app.api_fundtx(body)
            done = queue.call_args.kwargs['done']
            other = json.dumps(app.MODES['legacy'].to_json(app.LOCKS['legacy'].level(92), 'regtest'))
            mine = (self.b / app.FILES['lock']).read_text()
            (self.b / app.FILES['lock']).write_text(other)                  # another sound lock, while the step ran
            done(0, [result.serialize().hex()])
            self.assertFalse((self.b / app.FILES['unsigned']).exists())
            self.assertEqual(app.state()['problem'], '')                    # nothing was written for the next look to find
            (self.b / app.FILES['lock']).write_text(mine)
            done(0, [result.serialize().hex()])                             # the lock it was built for: kept
            self.assertEqual((self.b / app.FILES['unsigned']).read_text().strip(), result.serialize().hex())

    def test_deposit_recovers_original_key_after_interrupted_publication(self):
        app.STATE.update(network='regtest', mode='legacy')
        Path(app.path('lock')).write_text('{"network":"regtest"}')
        key_file, public = Path(app.path('deposit_key')), Path(app.path('deposit'))
        commit = cli._atomic_private_write
        def stop_before_address(path, text):
            if Path(path) == public: raise OSError('interrupted')
            commit(path, text)
        with patch.object(cli, '_atomic_private_write', side_effect=stop_before_address), self.assertRaises(OSError):
            app.api_deposit({})
        original = key_file.read_bytes()
        self.assertFalse(public.exists())
        addr = json.loads(original)['address']
        with patch.object(app.secrets, 'randbelow', side_effect=AssertionError('rotated key')):
            self.assertEqual(app.api_deposit({}), {'address': addr})
            self.assertEqual(app.api_deposit({}), {'address': addr})
        self.assertEqual(public.read_text().strip(), addr)
        self.assertEqual(key_file.read_bytes(), original)
        public.write_text(addr[:8])
        self.assertEqual(app.published_deposit(), '')
        self.assertEqual(app.api_deposit({}), {'address': addr})
        self.assertEqual(app.published_deposit(), addr)
        key_file.unlink()
        self.assertEqual(app.published_deposit(), '')
        with self.assertRaisesRegex(ValueError, 'key is missing'):
            app.api_deposit({})
        self.assertFalse(key_file.exists())

    def test_deposit_key_sync_failure_never_publishes_an_address(self):
        app.STATE.update(network='regtest', mode='legacy')
        Path(app.path('lock')).write_text('{"network":"regtest"}')
        with patch.object(os, 'fsync', side_effect=OSError('disk error')), self.assertRaises(OSError):
            app.api_deposit({})
        self.assertFalse(Path(app.path('deposit')).exists())
        self.assertFalse(Path(app.path('deposit_key')).exists())

    def test_mainnet_commands_refuse_unusable_verifier_before_creating_a_file(self):
        invalid = self.b / 'invalid-verifier'
        invalid.write_text('ordinary text')
        for executable in (self.b / 'missing', invalid):
            with patch.object(cli.check, 'VERIFIER', str(executable)):
                for mode in ('p2wsh', 'legacy'):
                    lock = self.a / (mode + '.json')
                    with self.assertRaisesRegex(SystemExit, 'verifier'):
                        cli.main([mode, 'new', str(lock), '--network', 'main'])
                    self.assertFalse(lock.exists())

    def test_verifier_probe_requires_both_verdicts_and_a_successful_exit(self):
        for result in ('1\n1\n', '0\n0\n', '?', ''):
            with patch.object(app.check.subprocess, 'run', return_value=SimpleNamespace(stdout=result)):
                with self.assertRaisesRegex(ValueError, 'verifier'):
                    app.api_new({})
        with patch.object(app.check.subprocess, 'run', side_effect=subprocess.TimeoutExpired('verifier', 5)):
            with self.assertRaisesRegex(ValueError, 'verifier'):
                app.check.require_verifier()
        with patch.object(app.check.subprocess, 'run', return_value=SimpleNamespace(stdout='1\n0\n')) as run:
            app.check.require_verifier()
            self.assertTrue(run.call_args.kwargs['check'])
            self.assertEqual(len(run.call_args.kwargs['input'].splitlines()), 2)

    def test_mainnet_legacy_creation_requires_the_selected_levels_lengths(self):
        lock = str(self.b / 'legacy.json')
        with patch.object(cli.check, 'require_verifier'), patch.object(cli, '_write_secret') as write:
            for lengths in (['59'], ['56', '56', '56', '59']):
                with self.assertRaisesRegex(SystemExit, 'lengths'):
                    cli.main(['legacy', 'new', lock, '--level', '124', '--D', *lengths])
            write.assert_not_called()
            with patch('builtins.print'):
                cli.main(['legacy', 'new', lock, '--level', '124', '--D', '56'])
                cli.main(['legacy', 'new', lock, '--network', 'regtest', '--D', '59'])
            self.assertEqual(write.call_count, 2)

    def test_windows_executable_discovery_and_cpu_selection(self):
        for name in ('bitcoind.exe', 'search_cpu.exe'):
            exe = self.b / name
            exe.touch()
            exe.chmod(0o700)
        # Exercise Windows filename selection on every platform without constructing WindowsPath on POSIX.
        binary_dir = str(self.b)
        with patch.object(os, 'name', 'nt'), patch.dict(os.environ, BITCOIN_BIN=binary_dir), patch.object(app.solver, 'SOLVER_DIR', binary_dir):
            self.assertEqual(app.check.bitcoind(), os.path.join(binary_dir, 'bitcoind.exe'))
            binary = app.solver.default_solver()
            self.assertEqual(binary, os.path.join(binary_dir, 'search_cpu.exe'))
            self.assertTrue(app.solver.is_cpu(binary))
            self.assertFalse(app.solver.is_cpu('search.exe'))
            self.assertEqual(app.build_name(), 'search_cpu')
            with patch.object(cli.legacy_four_solver, 'cpu_has_sha', return_value=True):
                self.assertIsNone(cli.legacy_search_how(None))
            with patch.object(cli.legacy_four_solver, 'cpu_has_sha', return_value=False):
                self.assertEqual(cli.legacy_search_how(None), binary)

    def test_verifier_path_is_the_file_cargo_builds(self):
        self.assertEqual(os.path.basename(app.check.VERIFIER), 'qsb_verify.exe' if os.name == 'nt' else 'qsb_verify')

    def test_new_callback_keeps_original_folder_and_network(self):
        with patch.object(app.check, 'require_verifier'), patch.object(app, 'run_job') as queue:
            app.api_new({})
        app.STATE.update(folder=str(self.b), network='regtest')
        queue.call_args.kwargs['done'](0, ['fund once: abcdefghijklmnop'])
        self.assertEqual((self.a / app.FILES['kind']).read_text().strip(), 'segwit 80 main')
        self.assertEqual((self.a / app.FILES['address']).read_text().strip(), 'abcdefghijklmnop')
        self.assertEqual(list(self.b.iterdir()), [])

    def test_browser_launch_failure_keeps_token_off_browser_command_line(self):
        with patch.object(app.webbrowser, 'open', return_value=False) as launch:
            app.open_in_browser('http://127.0.0.1:8080/?t=test-secret')
        launch.assert_called_once()
        uri = launch.call_args.args[0]
        self.assertTrue(uri.startswith('file:'))
        self.assertNotIn('test-secret', uri)

    def test_busy_or_invalid_settings_leave_selection_unchanged(self):
        change = dict(home=str(self.b), network='main', mode='segwit', level='80')
        before = app.STATE.copy()
        with patch.dict(app.JOB, running=True), self.assertRaisesRegex(ValueError, 'running'):
            app.api_settings(change)
        with self.assertRaises(ValueError):
            app.api_settings(dict(change, level='bogus'))
        self.assertEqual(before, app.STATE)

    def test_request_from_stale_tab_is_rejected_before_action(self):
        action = Mock()
        with self.assertRaisesRegex(ValueError, 'selected vault changed'):
            app.dispatch(action, {'expected_folder': str(self.b)})
        action.assert_not_called()

    def test_switch_during_status_check_and_reorg(self):
        self.vault(self.a, network='main')
        spent = self.spent(self.a)
        entered, release = threading.Event(), threading.Event()
        def delayed(txid):
            entered.set()
            self.assertTrue(release.wait(5))
            return dict(txid=txid, state='mined', height=101)
        with patch.object(app, 'tx_status', delayed):
            thread = threading.Thread(target=app.dispatch, args=(app.api_spend_status, {}))
            thread.start()
            try:
                self.assertTrue(entered.wait(5))
                app.dispatch(app.api_settings, dict(folder=str(self.b), network='main', mode='segwit', level='64'))
            finally:
                release.set()
                thread.join(5)
        self.assertFalse((self.b / app.FILES['mined']).exists())
        marker = self.a / app.FILES['mined']
        self.assertEqual(marker.read_text().strip(), spent.txid() + ' 101')
        app.STATE['folder'] = str(self.a)
        for status, present in [('unknown', True), ('mempool', False)]:
            with patch.object(app, 'tx_status', return_value={'state': status}):
                app.api_spend_status({})
            self.assertEqual(marker.exists(), present)

    def test_status_requires_a_boolean_and_integer_height(self):
        for response in [{'confirmed': 'false'}, {'confirmed': True, 'block_height': True}]:
            with patch.object(app.urllib.request, 'urlopen', return_value=io.BytesIO(json.dumps(response).encode())):
                self.assertEqual(app.tx_status('a' * 64)['state'], 'unknown')

    def test_index_embedding_keeps_markup_as_json(self):
        note = 'HTML documentation: <!-- example <script> example'
        idx = dict(version=1, entries=[], load_note=note)
        with patch.object(app, 'explorer_index', return_value=(json.dumps(idx).encode(), None)):
            page = app.explorer_page()
        data = page.split('<script id="data" type="application/json">')[1].split('</script>')[0]
        self.assertNotIn('<', data)
        self.assertEqual(json.loads(data)['load_note'], note)

    def test_display_keys_serve_only_their_own_sandboxed_pages(self):
        from http.client import HTTPConnection
        from http.server import ThreadingHTTPServer
        with ThreadingHTTPServer(('127.0.0.1', 0), app.Handler) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                for route, key, wrong in [('explorer', app.EXPLORER_KEY, app.EXPLAINER_KEY),
                                          ('explainer', app.EXPLAINER_KEY, app.EXPLORER_KEY)]:
                    conn = HTTPConnection(*server.server_address, timeout=5)
                    with patch.object(app, 'explorer_index', return_value=(b'{"version":1,"entries":[]}', None)):
                        conn.request('GET', f'/{route}?k={key}')
                        with conn.getresponse() as res:
                            self.assertEqual(res.status, 200)
                            self.assertNotIn(app.TOKEN.encode(), res.read())
                            policy = res.getheader('Content-Security-Policy')
                            self.assertIn('sandbox allow-scripts', policy)
                            self.assertNotIn('allow-same-origin', policy)
                            self.assertIn("connect-src 'none'", policy)
                    for url in (f'/{route}?k={wrong}', '/api/state'):
                        conn.request('GET', url, headers={'X-Token': key})
                        with conn.getresponse() as res:
                            self.assertEqual(res.status, 403)
                            res.read()
                    conn.close()
            finally:
                server.shutdown()
                thread.join()

    def test_index_origin_and_redirect_validation(self):
        self.assertFalse(app._index_is_url('http://localhost.example.invalid/data'))
        self.assertTrue(app._index_is_url('http://127.0.0.1:8000/data'))
        req = app.urllib.request.Request('https://example.invalid/index')
        with self.assertRaisesRegex(ValueError, 'origin'):
            app.IndexRedirect().redirect_request(req, None, 302, 'Found', {}, 'http://localhost/private')

    # ---- several addresses, and change to a new vault
    W, S = bytes([0, 20]) + bytes(20), bytes([0, 32]) + bytes(32)        # a P2WPKH and a P2WSH output's script

    def addr(self, n, wide=False, network='regtest'):
        from qsb2 import tx as txm
        return txm.segwit_address(network, 0, bytes([n]) * (32 if wide else 20))

    def test_the_spends_size_counts_every_output(self):
        from qsb2 import legacy_four, p2wsh_pins, p2wsh_tags
        for lock in (p2wsh_tags.TagLock.level(80), p2wsh_pins.PinLock.level(88)):
            one = lock.spend_vsize(self.W)
            self.assertEqual(lock.spend_vsize([self.W]), one)
            self.assertEqual(lock.spend_vsize([self.W, self.W]) - one, 31)      # a P2WPKH output past the first
            self.assertEqual(lock.spend_vsize([self.W, self.S]) - one, 43)      # P2WSH or Taproot
        lk = legacy_four.Lock.level(124)
        self.assertEqual(lk.spend_size([self.W, self.W]) - lk.spend_size(self.W), 31)
        self.vault(self.a)
        one = app.spend_vbytes('segwit', '64', self.addr(1))
        self.assertEqual(app.spend_vbytes('segwit', '64', [self.addr(1), self.addr(2, True)]) - one, 43)
        self.assertEqual(app.spend_vbytes('segwit', '64', [self.addr(1)], change=True) - one, 43)   # the change vault: P2WSH
        self.assertEqual(app.api_spend_size({'outputs': [{'to': self.addr(1)}, {'to': ''}], 'change': True})['vbytes'], one + 31 + 43)

    def test_the_command_takes_an_amount_for_each_address_and_one_for_the_rest(self):
        a, b, c = self.addr(1), self.addr(2), self.addr(3)
        spk = lambda x: cli.script_of_address(x, 'regtest')                 # noqa: E731
        self.assertEqual(cli.pay_outputs([a], 10_000, 500, 'regtest'), [(9_500, spk(a))])
        self.assertEqual(cli.pay_outputs([f'{a}:3000', b, f'{c}:1000'], 10_000, 500, 'regtest'), [(3_000, spk(a)), (5_500, spk(b)), (1_000, spk(c))])
        self.assertEqual(cli.pay_outputs([f'{a}:3000', f'{b}:6500'], 10_000, 500, 'regtest'), [(3_000, spk(a)), (6_500, spk(b))])
        for tos, why in (([f'{a}:3000', f'{b}:3000'], 'do not add up'), ([a, b], 'one address only'), ([a, f'{a}:5'], 'named twice'),
                         ([f'{a}:0', b], 'above 0'), ([f'{a}:9400', b], 'too little to pay out'), ([f'{a}:100', b], 'under the 330'),
                         (['nonsense'], 'not an address'), ([self.addr(1, network='main')], 'not an address of regtest')):
            with self.assertRaisesRegex(SystemExit, why, msg=tos): cli.pay_outputs(tos, 10_000, 500, 'regtest')
        with self.assertRaisesRegex(SystemExit, 'pay any change to a new lock'):        # never back to the coin's own lock
            cli.pay_outputs([f'{a}:1000', b], 10_000, 500, 'regtest', own=(spk(b),))

    def test_legacy_takes_one_output_in_the_solver_and_says_so_before_the_search(self):
        from qsb2 import legacy_four, legacy_four_solver as lfs
        coin = ('ab' * 32, 0)
        for level in sorted(legacy_four.LEVELS):
            lock = legacy_four.Lock.level(level)
            self.assertEqual(lfs.outputs_fit(lock, coin, [(1_000, self.W)]), '', level)
            self.assertEqual(lfs.outputs_fit(lock, coin, [(1_000, self.S)]), '', level)
            self.assertIn('too long for the solver', lfs.outputs_fit(lock, coin, [(1_000, self.W), (1_000, self.W)]), level)
        with patch.object(cli, 'legacy_search_how', return_value='/a/solver'), patch.object(cli.legacy_four_solver, 'search') as searched:
            with self.assertRaisesRegex(SystemExit, '2 output'): cli.legacy_build_spend(lock, coin, [(1_000, self.W), (1_000, self.W)])
            searched.assert_not_called()

    def test_the_page_refuses_rows_that_cannot_be_paid_before_anything_runs(self):
        from qsb2 import tx as txm
        self.vault(self.a)
        own = app.vault_address()
        self.funding(self.a, txm.script_of_address(own, 'regtest'), 100_000)
        (self.a / app.FILES['outpoint']).write_text(f'{txm.parse_tx(bytes.fromhex((self.a / app.FILES["funding"]).read_text().strip())).txid()}:0 100000\n')
        x, y = self.addr(1), self.addr(2)
        rows = lambda *r: [dict(to=t, sats=v) for t, v in r]                 # noqa: E731
        with patch.object(app, 'run_job') as queue:
            for body, field, why in ((dict(outputs=rows((own, ''))), 'to_0', 'address of this vault'),
                                     (dict(outputs=rows((x, '1000'), (x, ''))), 'to_1', 'paid in row 1'),
                                     (dict(outputs=rows((x, ''), (y, ''))), 'sats_1', 'One address only'),
                                     (dict(outputs=rows((x, '1000'))), 'sats_0', 'Leave one amount empty'),
                                     (dict(outputs=rows((x, '')), change=True), 'sats_0', 'Enter an amount for each'),
                                     (dict(outputs=rows((x, '200'), (y, ''))), 'sats_0', 'At least 330'),
                                     (dict(outputs=rows((x, '97000')), change=True), 'sats_0', 'too little for a vault'),
                                     (dict(outputs=rows((x, '99000'), (y, ''))), 'sats_1', 'too little to pay out')):
                with self.assertRaises(app.FieldError, msg=body) as e: app.dispatch(app.api_spend, dict(fee_rate=2, **body))
                self.assertEqual(e.exception.field, field, body); self.assertIn(why, str(e.exception), body)
            with self.assertRaises(app.Confirm) as e:                       # change worth less than its own spend: asked
                app.dispatch(app.api_spend, dict(fee_rate=2, outputs=rows((x, '93000')), change=True))
            self.assertEqual(e.exception.key, 'small_change_ok'); self.assertEqual(e.exception.value, 100_000 - 93_000 - 2 * app.spend_vbytes('segwit', '64', [x], True))
            queue.assert_not_called()
        self.assertEqual(sorted(p.name for p in Path(app.STATE['home']).iterdir()), ['A', 'B'])     # no change vault made
        self.vault(self.b, 'legacy')
        self.funding(self.b, app.lock_of('legacy', '92').script, 50_000)
        lock = app.legacy_four.from_json(json.loads((self.b / app.FILES['lock']).read_text()))
        self.funding(self.b, lock.script, 50_000)
        with patch.object(app, 'run_job') as queue:
            for body in (dict(outputs=rows((x, '1000'), (y, ''))), dict(outputs=rows((x, '1000')), change=True)):
                with self.assertRaisesRegex(ValueError, 'Legacy PQSB pays one address'): app.dispatch(app.api_spend, dict(fee_rate=2, **body))
            queue.assert_not_called()

    def change_spend(self):
        """A SegWit vault in A, funded, whose spend with change runs as far as the command line would take it here: the
        change vault made by `p2wsh new`, then the spend written. (the job's steps, the parent, the change vault)"""
        from qsb2 import tx as txm
        self.vault(self.a)
        f = self.funding(self.a, txm.script_of_address(app.vault_address(), 'regtest'), 100_000)
        (self.a / app.FILES['outpoint']).write_text(f'{f.txid()}:0 100000\n')
        steps = []

        def job(kind, args, env_extra=None, done=None, then=None):
            steps.append(list(map(str, args)))
            if args[1] == 'new':                                            # p2wsh new: the change vault's secrets
                lock = app.LOCKS['segwit'].level(int(args[4]))
                Path(args[2]).write_text(json.dumps(app.MODES['segwit'].to_json(lock, args[6])))
                nxt = then(0, [f'fund once: {txm.p2wsh_address(args[6], lock.script)}'])
                if nxt: job(kind, nxt[0], done=nxt[1], then=nxt[2])
            else:                                                           # p2wsh spend: the outputs as asked, written
                tos = [args[i + 1] for i, a in enumerate(args) if a == '--to']
                outs = cli.pay_outputs(tos, int(args[args.index('--amount') + 1]), int(args[args.index('--fee') + 1]), 'regtest')
                t = txm.Tx(2, 0); t.inputs.append(txm.Input(f.txid(), 0)); t.outputs = outs
                Path(args[2]).with_name(app.FILES['spend']).write_text(t.serialize().hex() + '\n')
                done(0, [])
        with patch.object(app, 'run_job', side_effect=job):
            app.dispatch(app.api_spend, dict(fee_rate=2, outputs=[dict(to=self.addr(1), sats='40000')], change=True))
        return steps, str(self.a), str(Path(app.STATE['home']) / 'vault-01')

    def test_the_change_vault_is_made_before_the_search_and_funded_by_the_spend(self):
        from qsb2 import tx as txm
        steps, parent, child = self.change_spend()
        self.assertEqual([s[:2] for s in steps], [['p2wsh', 'new'], ['p2wsh', 'spend']])       # one job: the vault, then the spend
        caddr = app.vault_checked(child)['address']
        self.assertEqual([steps[1][i + 1] for i, a in enumerate(steps[1]) if a == '--to'], [f'{self.addr(1)}:40000', caddr])
        raw = (self.a / app.FILES['spend']).read_text().strip(); t = txm.parse_tx(bytes.fromhex(raw))
        self.assertEqual((Path(child) / app.FILES['funding']).read_text().strip(), raw)          # the spend is its funding
        self.assertEqual((Path(child) / app.FILES['outpoint']).read_text().strip(), f'{t.txid()}:1 {t.outputs[1][0]}')
        self.assertEqual(app.vault_problem(child), '')
        s = app.state()
        self.assertEqual(s['change'], dict(name='vault-01', sats=t.outputs[1][0], funded=True))
        v = {x['name']: x for x in s['vaults']}['vault-01']
        self.assertEqual((v['status'], v['change_from'], v['waiting'], v['sats']), ('funded', 'A', False, t.outputs[1][0]))
        self.assertEqual(t.outputs[1][0], 100_000 - 40_000 - 2 * app.spend_vbytes('segwit', '64', [self.addr(1)], True))

    def test_a_funding_cut_short_between_the_spend_and_the_change_vault_is_finished_at_the_next_look(self):
        steps, parent, child = self.change_spend()
        for name in ('funding', 'outpoint'): (Path(child) / app.FILES[name]).unlink()     # as if stopped before settle_change
        self.assertTrue(app.change_of(child))                                           # waiting, and the spend pays it
        app.STATE.update(folder=child); app.state()
        self.assertEqual((Path(child) / app.FILES['funding']).read_text().strip(), (self.a / app.FILES['spend']).read_text().strip())

    def test_a_vault_that_waits_for_change_takes_no_payment_and_is_not_opened_at_the_start(self):
        from qsb2 import tx as txm
        self.vault(self.a); self.vault(self.b)
        (self.b / app.FILES['change_of']).write_text('../A\n'); (self.a / app.FILES['change']).write_text('../B\n')
        app.STATE.update(folder=str(self.b))
        s = app.state()
        self.assertEqual((s['address'], s['change_of']), ('', 'A'))           # no address to pay: it waits for A's change
        pay = txm.Tx(2, 0); pay.inputs.append(txm.Input('33' * 32, 0))
        pay.outputs.append((50_000, txm.script_of_address(app.vault_checked()['address'], 'regtest')))
        with patch.object(app, 'NODE', Mock()) as node:
            for step, body in ((app.api_lock_paid, {'hex': pay.serialize().hex()}), (app.api_node_pay, {'sats': 50_000})):
                with self.assertRaisesRegex(ValueError, 'takes the change of A', msg=step.__name__): app.dispatch(step, body)
            node.call.assert_not_called()
        with patch.object(wizard, 'A', app), patch.object(wizard, 'say'), patch.object(wizard, 'payment') as paid:
            with self.assertRaisesRegex(ValueError, 'takes the change of A'): wizard.fund('segwit')
            paid.assert_not_called()
        app.open_latest()
        self.assertEqual(app.STATE['folder'], str(self.a))
        self.spent(self.a)                                                   # A's spend pays someone else: B is free again
        app.STATE.update(folder=str(self.b))
        self.assertIsNone(app.change_of()); self.assertNotEqual(app.state()['address'], '')

    def test_the_regtest_node_finds_a_spend_mined_by_any_of_its_outputs(self):
        from qsb2 import tx as txm
        self.vault(self.a)
        t = txm.Tx(2, 0); t.inputs.append(txm.Input('44' * 32, 0)); t.outputs += [(1_000, self.W), (2_000, self.S)]
        (self.a / app.FILES['spend']).write_text(t.serialize().hex() + '\n')
        node = Mock(); node.call.side_effect = lambda m, *a: 110 if m == 'getblockcount' else None if a[1] == 0 else {'confirmations': 3}
        with patch.object(app, 'NODE', node):                                 # output 0 is spent already; 1 is not
            self.assertEqual(app.spend_mined(), dict(txid=t.txid(), height=108))

    def test_the_wizard_asks_for_each_address_then_where_the_rest_goes(self):
        x, y = self.addr(1), self.addr(2)
        script = {'to': x, 'sats': '1000', 'then_0': 'a', 'to_1': y, 'sats_1': '2,500', 'then_1': 'c'}
        app.STATE.update(network='regtest')
        with patch.object(wizard, 'A', app), patch.object(wizard, 'ANSWERS', lambda k: script[k]), patch.object(wizard, 'say'):
            self.assertEqual(wizard.recipients('segwit'), ([dict(to=x, sats='1000'), dict(to=y, sats='2500')], True))
            script.update(then_0='a', sats_1='')
            self.assertEqual(wizard.recipients('segwit'), ([dict(to=x, sats='1000'), dict(to=y, sats='')], False))
            self.assertEqual(wizard.recipients('legacy'), ([dict(to=x, sats='')], False))


if __name__ == '__main__':
    unittest.main()
