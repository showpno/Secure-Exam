"""
keys.py — (de)serialize key objects to/from the JSON-able dicts stored in the
local encrypted bundle and in the client session.
"""

from __future__ import annotations

from .crypto.rsa import RSAPrivateKey, RSAPublicKey
from .crypto.elgamal import (
    ElGamalParams, ElGamalPrivateKey, ElGamalPublicKey,
)


def rsa_priv_to_dict(k: RSAPrivateKey) -> dict:
    return {"n": str(k.n), "e": str(k.e), "d": str(k.d), "p": str(k.p),
            "q": str(k.q), "dp": str(k.dp), "dq": str(k.dq), "qinv": str(k.qinv)}


def rsa_priv_from_dict(d: dict) -> RSAPrivateKey:
    return RSAPrivateKey(n=int(d["n"]), e=int(d["e"]), d=int(d["d"]), p=int(d["p"]),
                         q=int(d["q"]), dp=int(d["dp"]), dq=int(d["dq"]), qinv=int(d["qinv"]))


def rsa_pub_from_dict(d: dict) -> RSAPublicKey:
    return RSAPublicKey(n=int(d["n"]), e=int(d["e"]))


def eg_priv_to_dict(k: ElGamalPrivateKey) -> dict:
    return {"p": str(k.params.p), "g": str(k.params.g), "x": str(k.x), "y": str(k.y)}


def eg_priv_from_dict(d: dict) -> ElGamalPrivateKey:
    params = ElGamalParams(p=int(d["p"]), g=int(d["g"]))
    return ElGamalPrivateKey(params=params, x=int(d["x"]), y=int(d["y"]))


def eg_pub_from_dict(d: dict) -> ElGamalPublicKey:
    params = ElGamalParams(p=int(d["p"]), g=int(d["g"]))
    return ElGamalPublicKey(params=params, y=int(d["y"]))
