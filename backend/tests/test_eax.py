"""Notre EAX générique, branché sur AES, doit reproduire l'EAX de pycryptodome."""
import os

import pytest
from Crypto.Cipher import AES

from infrascope.importers.pkt.eax import Eax, EaxAuthenticationError


class _Aes:
    def __init__(self, key):
        self._c = AES.new(key, AES.MODE_ECB)

    def encrypt_block(self, b):
        return self._c.encrypt(b)


@pytest.mark.parametrize("length", [0, 1, 15, 16, 17, 31, 32, 33, 100])
@pytest.mark.parametrize("hlen", [0, 5, 16])
def test_matches_reference(length, hlen):
    key, nonce = os.urandom(16), os.urandom(16)
    pt, hdr = os.urandom(length), os.urandom(hlen)
    ref = AES.new(key, AES.MODE_EAX, nonce=nonce, mac_len=16)
    ref.update(hdr)
    ct, tag = ref.encrypt_and_digest(pt)
    ours = Eax(_Aes(key))
    assert ours.encrypt(nonce, pt, hdr) == ct + tag
    assert ours.decrypt(nonce, ct + tag, hdr) == pt


def test_bad_tag_rejected():
    key, nonce = os.urandom(16), os.urandom(16)
    e = Eax(_Aes(key))
    blob = bytearray(e.encrypt(nonce, b"bonjour"))
    blob[0] ^= 1
    with pytest.raises(EaxAuthenticationError):
        e.decrypt(nonce, bytes(blob))
