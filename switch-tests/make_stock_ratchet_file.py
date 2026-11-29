# SPDX-License-Identifier: MIT
# Copyright (c) 2026 jrl290
#
# Makes switch-tests/fixtures/stock_ratchet_file.json: an lxmf.delivery
# destination's ratchet file as stock RNS writes it, with the identity that
# signed it, through RNS's public API only (Identity, Destination,
# enable_ratchets, announce). Run with the workspace venv:
#   TMPDIR=<scratch> .venv/bin/python -I switch-tests/make_stock_ratchet_file.py <scratch config folder>
import json, os, sys
import RNS, msgpack

cfg = sys.argv[1]
os.makedirs(cfg, exist_ok=True)
with open(os.path.join(cfg, 'config'), 'w') as f:
    f.write("[reticulum]\n  enable_transport = False\n  share_instance = No\n[logging]\n  loglevel = 2\n[interfaces]\n")
RNS.Reticulum(configdir=cfg)
identity = RNS.Identity()
destination = RNS.Destination(identity, RNS.Destination.IN, RNS.Destination.SINGLE, "lxmf", "delivery")
path = os.path.join(cfg, 'ratchets')
destination.enable_ratchets(path)
destination.announce()
data = open(path, 'rb').read()
keys = msgpack.unpackb(msgpack.unpackb(data, raw=False)['ratchets'], raw=False)
out = {
    'about': 'An lxmf.delivery ratchet file as stock RNS ' + RNS.__version__ + ' writes it (make_stock_ratchet_file.py).',
    'identityPrivateKey': identity.get_private_key().hex(),
    'file': data.hex(),
    'ratchetPrivateKeys': [k.hex() for k in keys],
}
here = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(here, 'fixtures', 'stock_ratchet_file.json'), 'w') as f:
    json.dump(out, f, indent=2)
    f.write('\n')
print('written:', len(data), 'bytes,', len(keys), 'ratchet(s)')
