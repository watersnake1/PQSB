"""Transactions: serialization, the two signature digests (legacy and BIP 143), and addresses."""
import hashlib
import struct

from .script import sha256d

ALL = 0x01
SEQ_NO_RELATIVE = 0x80000000          # bit 31 of the sequence number: no relative time lock


def varint(n):
    if n < 0xfd: return bytes([n])
    if n <= 0xffff: return b'\xfd' + struct.pack('<H', n)
    if n <= 0xffffffff: return b'\xfe' + struct.pack('<I', n)
    return b'\xff' + struct.pack('<Q', n)


def outputs_size(scripts):
    """The bytes of a transaction's outputs that pay these scripts, their count in front: for each, 8 for the amount,
    then the script with its length. One script (bytes) is one output. A P2WPKH output is 31 bytes, P2WSH or Taproot 43."""
    if isinstance(scripts, (bytes, bytearray)): scripts = [scripts]
    return len(varint(len(scripts))) + sum(8 + len(varint(len(s))) + len(s) for s in scripts)


def read_varint(b, i):
    v = b[i]
    if v < 0xfd: return v, i + 1
    if v == 0xfd: return int.from_bytes(b[i + 1:i + 3], 'little'), i + 3
    if v == 0xfe: return int.from_bytes(b[i + 1:i + 5], 'little'), i + 5
    return int.from_bytes(b[i + 1:i + 9], 'little'), i + 9


class Input:
    def __init__(self, txid, vout, sequence=0xffffffff, script_sig=b'', witness=None):
        self.txid, self.vout, self.sequence, self.script_sig = txid, vout, sequence, script_sig
        self.witness = list(witness or [])

    def outpoint(self):
        return bytes.fromhex(self.txid)[::-1] + struct.pack('<I', self.vout)


class Tx:
    def __init__(self, version=2, locktime=0):
        self.version, self.locktime = version, locktime
        self.inputs, self.outputs = [], []           # outputs: (value in sats, scriptPubKey)

    def serialize(self, witness=True):
        wit = witness and any(i.witness for i in self.inputs)
        b = struct.pack('<i', self.version) + (b'\x00\x01' if wit else b'') + varint(len(self.inputs))
        for i in self.inputs:
            b += i.outpoint() + varint(len(i.script_sig)) + i.script_sig + struct.pack('<I', i.sequence)
        b += varint(len(self.outputs))
        for v, spk in self.outputs:
            b += struct.pack('<q', v) + varint(len(spk)) + spk
        if wit:
            for i in self.inputs:
                b += varint(len(i.witness)) + b''.join(varint(len(x)) + x for x in i.witness)
        return b + struct.pack('<I', self.locktime)

    def txid(self):
        return sha256d(self.serialize(False))[::-1].hex()

    def weight(self):
        return 3 * len(self.serialize(False)) + len(self.serialize(True))

    def vsize(self):
        return -(-self.weight() // 4)

    def outputs_bytes(self):
        return b''.join(struct.pack('<q', v) + varint(len(spk)) + spk for v, spk in self.outputs)

    # ---- the legacy digest, type ALL
    def legacy_preimage(self, index, script_code):
        b = struct.pack('<i', self.version) + varint(len(self.inputs))
        for k, i in enumerate(self.inputs):
            code = script_code if k == index else b''
            b += i.outpoint() + varint(len(code)) + code + struct.pack('<I', i.sequence)
        b += varint(len(self.outputs)) + self.outputs_bytes()
        return b + struct.pack('<II', self.locktime, ALL)

    def legacy_digest(self, index, script_code):
        """script_code: already with FindAndDelete applied and OP_CODESEPARATORs left out."""
        return int.from_bytes(sha256d(self.legacy_preimage(index, script_code)), 'big')

    # ---- the BIP 143 digest, type ALL
    def bip143_preimage(self, index, script_code, amount):
        i = self.inputs[index]
        prevouts = sha256d(b''.join(x.outpoint() for x in self.inputs))
        sequences = sha256d(b''.join(struct.pack('<I', x.sequence) for x in self.inputs))
        outs = sha256d(self.outputs_bytes())
        return (struct.pack('<i', self.version) + prevouts + sequences + i.outpoint() + varint(len(script_code))
                + script_code + struct.pack('<qI', amount, i.sequence) + outs + struct.pack('<II', self.locktime, ALL))

    def bip143_digest(self, index, script_code, amount):
        return int.from_bytes(sha256d(self.bip143_preimage(index, script_code, amount)), 'big')


def parse_tx(raw):
    """A Tx from raw bytes, with its inputs' scripts and witnesses."""
    tx = Tx(struct.unpack('<i', raw[:4])[0])
    seg = raw[4] == 0 and raw[5] == 1
    i = 6 if seg else 4
    n, i = read_varint(raw, i)
    for _ in range(n):
        txid = raw[i:i + 32][::-1].hex(); vout = struct.unpack('<I', raw[i + 32:i + 36])[0]; i += 36
        ls, i = read_varint(raw, i); ss = raw[i:i + ls]; i += ls
        tx.inputs.append(Input(txid, vout, struct.unpack('<I', raw[i:i + 4])[0], ss)); i += 4
    n, i = read_varint(raw, i)
    for _ in range(n):
        v = struct.unpack('<q', raw[i:i + 8])[0]; i += 8
        ls, i = read_varint(raw, i); tx.outputs.append((v, raw[i:i + ls])); i += ls
    if seg:
        for inp in tx.inputs:
            k, i = read_varint(raw, i)
            for _ in range(k):
                ls, i = read_varint(raw, i); inp.witness.append(raw[i:i + ls]); i += ls
    tx.locktime = struct.unpack('<I', raw[i:i + 4])[0]
    if i + 4 != len(raw): raise ValueError('trailing bytes after the transaction')
    return tx


# ---------------------------------------------------------------- addresses
HRP = {'main': 'bc', 'test': 'tb', 'signet': 'tb', 'regtest': 'bcrt'}
_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'


def _polymod(values):
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1ffffff) << 5 ^ v
        for i in range(5):
            chk ^= (0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3)[i] if (top >> i) & 1 else 0
    return chk


def _expand(hrp): return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _bits(data, frm, to, pad):
    acc, n, out, maxv = 0, 0, [], (1 << to) - 1
    for v in data:
        acc = acc << frm | v; n += frm
        while n >= to:
            n -= to; out.append(acc >> n & maxv)
    if pad and n: out.append(acc << (to - n) & maxv)
    elif not pad and (n >= frm or acc << (to - n) & maxv): raise ValueError('bad padding')
    return out


def segwit_address(network, version, program):
    hrp = HRP[network]
    data = [version] + _bits(program, 8, 5, True)
    const = 1 if version == 0 else 0x2bc830a3
    mod = _polymod(_expand(hrp) + data + [0] * 6) ^ const
    return hrp + '1' + ''.join(_CHARSET[d] for d in data + [mod >> 5 * (5 - i) & 31 for i in range(6)])


def p2wsh_address(network, script):
    return segwit_address(network, 0, hashlib.sha256(script).digest())


def dust(script):
    """The least an output with this script must hold for nodes to relay it, in sats: 330 for a SegWit output, 546 for
    one of the older kinds (P2PKH, P2SH)."""
    return 330 if script[:1] and (script[0] == 0 or 0x51 <= script[0] <= 0x60) else 546


def script_of_address(addr, network):
    """The scriptPubKey an address pays: segwit of any version, or a base58 P2PKH or P2SH address."""
    if not 14 <= len(addr) <= 90: raise ValueError('not an address by its length')
    low = addr.lower()
    if low.startswith(HRP[network] + '1'):
        if addr not in (low, addr.upper()): raise ValueError('an address is all lower case or all upper case')
        hrp, data = low[:low.rindex('1')], [_CHARSET.index(c) for c in low[low.rindex('1') + 1:]]
        if hrp != HRP[network]: raise ValueError('the address is for another network')
        const = _polymod(_expand(hrp) + data)
        if const not in (1, 0x2bc830a3): raise ValueError('bad address checksum')
        version, prog = data[0], bytes(_bits(data[1:-6], 5, 8, False))
        if version > 16: raise ValueError('no such witness version')
        if (version == 0) != (const == 1): raise ValueError('wrong checksum type for the witness version')
        if not 2 <= len(prog) <= 40 or (version == 0 and len(prog) not in (20, 32)): raise ValueError('bad witness program')
        return bytes([version + 0x50 if version else 0, len(prog)]) + prog
    alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
    n = 0
    for c in addr: n = n * 58 + alphabet.index(c)
    raw = bytes(len(addr) - len(addr.lstrip('1'))) + n.to_bytes((n.bit_length() + 7) // 8, 'big')   # each leading 1 is a zero byte
    if len(raw) != 25: raise ValueError('not an address by its length')
    if sha256d(raw[:-4])[:4] != raw[-4:]: raise ValueError('bad address checksum')
    ver, h = raw[0], raw[1:21]
    p2pkh, p2sh = (0x00, 0x05) if network == 'main' else (0x6f, 0xc4)
    if ver == p2pkh: return b'\x76\xa9\x14' + h + b'\x88\xac'
    if ver == p2sh: return b'\xa9\x14' + h + b'\x87'
    raise ValueError('an address of an unknown kind or of another network')
