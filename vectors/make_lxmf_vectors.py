"""Writes lxmf_vectors.json: byte-exact vectors for LXMF_BEHAVIOUR.md.

Every message, stamp and address in the file is made by stock LXMF 1.1.1 and
RNS 1.5.2, used as libraries from the workspace venv. Only these are replaced,
and only while a vector is being made:

- the randomness: os.urandom returns bytes derived from the vector's label,
  and the X25519 key generator returns fixed keys;
- the clock: time.time returns a fixed second;
- the transmit step: Transport.outbound records the packet instead of
  sending it;
- the stamp search runs in this process on every platform (LXMF uses worker
  processes on Linux, whose randomness this script cannot fix).

Data the web client builds and LXMF only reads (announce data, the /get
request data) is made with RNS's own msgpack, and read back with LXMF's own
parsers. After making the vectors, the script checks them against the rules
written in LXMF_BEHAVIOUR.md, using only hashlib, the cryptography package
and msgpack, never RNS or LXMF.

Run with the workspace venv, from anywhere:

    .venv/bin/python -I vectors/make_lxmf_vectors.py          # write the JSON
    .venv/bin/python -I vectors/make_lxmf_vectors.py --check  # exit 1 if it drifted

This script is ours (MIT, see the repository's LICENSE). LXMF and RNS keep
their own licence; nothing of either is copied here, they are imported.
"""

import argparse
import contextlib
import hashlib
import json
import re
import os
import struct
import sys
import tempfile
import threading
import time
import types
import unicodedata

try:
    import RNS
    import RNS.vendor.umsgpack as umsgpack
    from RNS.Cryptography import X25519PrivateKey
    import LXMF
    from LXMF import LXMessage
    import LXMF.LXStamper as LXStamper
    import LXMF.LXMF as LXMFconst
except ImportError:  # pragma: no cover - environment guard
    sys.stderr.write("RNS/LXMF are not importable: run with the workspace .venv (RNS 1.5.2, LXMF 1.1.1)\n")
    sys.exit(2)

import msgpack
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric import ed25519, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HERE = os.path.dirname(os.path.abspath(__file__))
OUT_PATH = os.path.join(HERE, "lxmf_vectors.json")

ROOT = b"Retichat-js lxmf vectors v1"
T0 = 1790000000.25   # a binary fraction, so every time below is exact
STAMP_COST = 8        # small, so the stamp search is quick


# --------------------------------------------------------------------------
# Fixed randomness, clock and transmit
# --------------------------------------------------------------------------

def fixed(label, n=32):
    out, i = b"", 0
    while len(out) < n:
        out += hashlib.sha256(ROOT + b"/" + label.encode() + b"/" + str(i).encode()).digest()
        i += 1
    return out[:n]


def x25519_key(label):
    k = bytearray(fixed(label))
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    return bytes(k)


class Inputs:
    def __init__(self):
        self.label, self.count, self.x25519, self.now = None, 0, [], T0
        self.sent, self.stray = [], []
        self.ticking = False

    def clock(self):
        # While a stamp is searched for, LXMF times the search: the clock then
        # moves on 1/1024 s at each reading, a fixed amount, so the time stays
        # the same from run to run.
        now = self.now
        if self.ticking:
            self.now += 1 / 1024
        return now

    def urandom(self, n):
        if threading.current_thread() is not threading.main_thread():
            self.stray.append((self.label, n))
        if self.label is None:
            raise AssertionError(f"LXMF or RNS drew {n} random bytes outside a vector step")
        b = fixed(f"{self.label}/urandom/{self.count}", n)
        self.count += 1
        return b

    @contextlib.contextmanager
    def step(self, label, x25519_keys=(), now=None, ticking=False):
        assert self.label is None
        self.label, self.count, self.x25519 = label, 0, list(x25519_keys)
        if now is not None:
            self.now = now
        self.ticking = ticking
        try:
            yield
        finally:
            self.label = None
            self.ticking = False
        assert not self.x25519, f"{label}: {len(self.x25519)} fixed X25519 keys were not used"


I = Inputs()


def patch(work):
    RNS.loglevel = RNS.LOG_ERROR
    os.urandom = I.urandom
    time.time = I.clock

    def generate(cls):
        if not I.x25519:
            raise AssertionError(f"{I.label}: an X25519 key was generated that the step did not fix")
        return cls.from_private_bytes(I.x25519.pop(0))
    X25519PrivateKey.generate = classmethod(generate)
    for sub in ("storage", "cache", "resources"):
        os.makedirs(os.path.join(work, sub))
    RNS.Reticulum.storagepath = os.path.join(work, "storage")
    RNS.Reticulum.cachepath = os.path.join(work, "cache")
    RNS.Reticulum.resourcepath = os.path.join(work, "resources")
    RNS.Reticulum._Reticulum__transport_enabled = False
    RNS.Reticulum._Reticulum__use_implicit_proof = True
    RNS.Reticulum._Reticulum__link_mtu_discovery = RNS.Reticulum.LINK_MTU_DISCOVERY
    RNS.Transport.owner = types.SimpleNamespace(is_connected_to_shared_instance=False)
    stub = types.SimpleNamespace(
        get_first_hop_timeout=lambda h: RNS.Reticulum.DEFAULT_PER_HOP_TIMEOUT,
        is_blackholed=lambda h: False, get_packet_rssi=lambda h: None,
        _used_destination_data=lambda h: None,
        get_packet_snr=lambda h: None, get_packet_q=lambda h: None,
        shared_instance_interface=None)
    RNS.Reticulum.get_instance = staticmethod(lambda: stub)

    def transmit(packet):
        if not packet.packed:
            packet.pack()
        packet.sent, packet.receipt = True, None
        I.sent.append(bytes(packet.raw))
        return True
    RNS.Transport.outbound = staticmethod(transmit)
    # The stamp search in this process, with the fixed randomness.
    LXStamper.job_linux = LXStamper.job_simple
    LXStamper.job_linux_managed = LXStamper.job_simple
    LXStamper.job_android = LXStamper.job_simple


def h(b):
    return b.hex() if b is not None else None


def identity(name):
    ident = RNS.Identity.from_bytes(x25519_key(f"{name}/x25519") + fixed(f"{name}/ed25519"))
    assert ident is not None
    return ident


def public_only(ident):
    p = RNS.Identity(create_keys=False)
    p.load_public_key(ident.get_public_key())
    return p


# --------------------------------------------------------------------------
# Making the vectors with LXMF
# --------------------------------------------------------------------------

def build(work):
    patch(work)
    v = {}
    alice, bob, node = identity("alice"), identity("bob"), identity("node")
    alice_in = RNS.Destination(alice, RNS.Destination.IN, RNS.Destination.SINGLE, "lxmf", "delivery")
    bob_in = RNS.Destination(bob, RNS.Destination.IN, RNS.Destination.SINGLE, "lxmf", "delivery")
    bob_out = RNS.Destination(public_only(bob), RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery")
    node_prop = RNS.Destination(node, RNS.Destination.IN, RNS.Destination.SINGLE, "lxmf", "propagation")
    # Bob knows Alice's key, as from her announce, so her signatures can be checked.
    RNS.Identity.remember(fixed("alice/announce", 32), alice_in.hash, alice.get_public_key(), None)

    for name, ident in (("alice", alice), ("bob", bob), ("node", node)):
        v[f"identity_{name}"] = {
            "pins": "3 addresses", "private_key": h(ident.get_private_key()),
            "public_key": h(ident.get_public_key()), "identity_hash": h(ident.hash),
        }
    v["addresses"] = {
        "pins": "3 addresses",
        "alice_lxmf_delivery": h(alice_in.hash), "bob_lxmf_delivery": h(bob_in.hash),
        "node_lxmf_propagation": h(node_prop.hash),
    }

    # 4 announce data
    entries = []
    for label, data in (
        ("the web client, no name", [None, None, []]),
        ("the web client, with its Announce Display Name", ["Alice".encode("utf-8"), None, []]),
        ("a stock LXMF client with a name and a stamp cost", ["Bob".encode("utf-8"), STAMP_COST, [LXMFconst.SF_COMPRESSION]]),
        ("a Distro Address", [None, None, [0xD0]]),
        ("another client, its name written as a str", ["Bob", None, [LXMFconst.SF_COMPRESSION]]),
    ):
        packed = umsgpack.packb(data)
        level, RNS.loglevel = RNS.loglevel, RNS.LOG_CRITICAL  # stock logs the str it cannot decode
        entries.append({
            "what": label, "app_data": h(packed),
            "stock_reads": {
                "display_name": LXMFconst.display_name_from_app_data(packed),
                "stamp_cost": LXMFconst.stamp_cost_from_app_data(packed),
                "compression": LXMFconst.compression_support_from_app_data(packed),
            },
        })
        RNS.loglevel = level
    entries[-1]["web_client_reads"] = {"display_name": "Bob"}
    v["delivery_announce_data"] = {"pins": "4.1 delivery announces", "examples": entries}
    pn_data = umsgpack.packb([False, int(T0), True, 256, 10240, [16, 3, 18], {LXMFconst.PN_META_NAME: b"Example node"}])
    assert LXMFconst.pn_announce_data_is_valid(pn_data)
    v["propagation_announce_data"] = {
        "pins": "4.2 propagation node announces", "app_data": h(pn_data),
        "stock_reads": {"valid": True, "stamp_cost": LXMFconst.pn_stamp_cost_from_app_data(pn_data),
                        "name": LXMFconst.pn_name_from_app_data(pn_data)},
    }

    # 5 messages
    def message(label, content, now, title="", fields=None, method=LXMessage.DIRECT, stamp_cost=None,
                ticket=None, eph=None):
        with I.step(label, x25519_keys=[eph] if eph else [], now=now, ticking=stamp_cost is not None):
            m = LXMessage(bob_out, alice_in, content, title, fields or {}, desired_method=method, stamp_cost=stamp_cost)
            if stamp_cost is not None or ticket is not None:
                m.defer_stamp = False
            if ticket is not None:
                m.outbound_ticket = ticket
            m.pack()
        got = LXMessage.unpack_from_bytes(m.packed)
        assert got.signature_validated and got.hash == m.hash, f"{label}: LXMF does not read its own message"
        return m

    def entry(m, pins, **more):
        e = {"pins": pins, "from": "identity_alice", "to": "identity_bob", "timestamp": m.timestamp,
             "title": h(m.title), "content": h(m.content), "packed": h(m.packed), "hash": h(m.hash),
             "signature": h(m.signature), "method": {1: "opportunistic", 2: "direct", 3: "propagated"}[m.method],
             "representation": {1: "packet", 2: "resource"}.get(m.representation)}
        e.update(more)
        return e

    eph = x25519_key("opportunistic/ephemeral")
    m = message("opportunistic", "Hello Bob", T0 + 10, method=LXMessage.OPPORTUNISTIC)
    with I.step("opportunistic-packet", x25519_keys=[eph]):
        RNS.Packet(bob_out, m.packed[16:]).send()
    packet = I.sent[-1]
    p = RNS.Packet(None, packet)
    assert p.unpack()
    p.destination = bob_in
    got = []
    bob_in.set_packet_callback(lambda data, pkt: got.append(data))
    assert bob_in.receive(p) and got == [m.packed[16:]]
    v["message_opportunistic"] = entry(m, "5 the message; 6.1 opportunistic",
                                       packet=h(packet), packet_ephemeral_private_key=h(eph))

    # 5.3 the largest message that goes opportunistically: 295 bytes of content,
    # 391 bytes of plaintext, 8 more than RNS's 383, in a packet of 499 bytes
    eph = x25519_key("opportunistic-largest/ephemeral")
    m = message("opportunistic-largest", "z" * 295, T0 + 15, method=LXMessage.OPPORTUNISTIC)
    assert m.method == LXMessage.OPPORTUNISTIC and len(m.packed) - 16 == 391
    with I.step("opportunistic-largest-packet", x25519_keys=[eph]):
        RNS.Packet(bob_out, m.packed[16:]).send()
    packet = I.sent[-1]
    assert len(packet) == 499
    one_more = message("opportunistic-one-more", "z" * 296, T0 + 16, method=LXMessage.OPPORTUNISTIC)
    assert one_more.method == LXMessage.DIRECT, "a byte more goes directly"
    v["message_opportunistic_largest"] = entry(m, "5.3 sizes; 6.1 the largest opportunistic message",
                                               packet=h(packet), packet_ephemeral_private_key=h(eph),
                                               one_byte_more_goes="direct")

    m = message("direct-packet", "x" * 300, T0 + 20)
    assert m.representation == LXMessage.PACKET and len(m.packed) <= RNS.Link.MDU
    v["message_direct_packet"] = entry(m, "5.3 sizes; 6.2 direct, as a link packet")
    m = message("direct-resource", "y" * 320, T0 + 30)
    assert m.representation == LXMessage.RESOURCE
    v["message_direct_resource"] = entry(m, "5.3 sizes; 6.2 direct, as a Resource")

    target = fixed("message/target", 32)
    fields = {
        LXMFconst.FIELD_FILE_ATTACHMENTS: [["notes.txt", b"attachment bytes"]],
        LXMFconst.FIELD_IMAGE: ["webp", fixed("image", 24)],
        0xD1: {0: "Alice".encode("utf-8")},
        LXMFconst.FIELD_TICKET: "0123456789abcdef",
    }
    m = message("fields", "With fields", T0 + 40, title="Title", fields=fields)
    v["message_with_fields"] = entry(m, "5.1 the payload; 9 fields")
    m = message("reaction", "", T0 + 50, fields={LXMFconst.FIELD_REACTION: {LXMFconst.REACTION_TO: target,
                                                                           LXMFconst.REACTION_CONTENT: "\U0001F44D".encode("utf-8")}})
    v["message_reaction"] = entry(m, "9 fields: a reaction", reacts_to=h(target))
    expires = int(T0) + 21 * 24 * 3600
    ticket = fixed("ticket", 16)
    m = message("ticket-field", "Here is a ticket", T0 + 60, fields={LXMFconst.FIELD_TICKET: [expires, ticket]})
    v["message_with_ticket"] = entry(m, "8.2 tickets", ticket_expires=expires, ticket=h(ticket))

    # 9: what the web client takes a message that carries its ticket for: a
    # delivery notification, a reaction or a message. Each is made by LXMF.
    web_ticket = "fedcba9876543210"
    reaction = {LXMFconst.REACTION_TO: target, LXMFconst.REACTION_CONTENT: "\U0001F44D".encode("utf-8")}
    cases = []
    for i, (what, fields, reads_as) in enumerate((
            ("no content, no attachment, and the ticket as a str", {LXMFconst.FIELD_TICKET: web_ticket},
             "notification"),
            ("the ticket as its 8 bytes in bin", {LXMFconst.FIELD_TICKET: bytes.fromhex(web_ticket)}, "notification"),
            ("a reaction that carries the ticket",
             {LXMFconst.FIELD_REACTION: reaction, LXMFconst.FIELD_TICKET: web_ticket}, "reaction"),
            ("an image with no caption that carries the ticket",
             {LXMFconst.FIELD_IMAGE: ["webp", fixed("image", 24)], LXMFconst.FIELD_TICKET: web_ticket}, "message"),
            ("a 40 that is not a map, so no reaction, and the ticket",
             {LXMFconst.FIELD_REACTION: "\U0001F44D", LXMFconst.FIELD_TICKET: web_ticket}, "notification"))):
        m = message(f"notification-or-not/{i}", "", T0 + 200 + i, fields=fields)
        cases.append({"what": what, "packed": h(m.packed), "hash": h(m.hash), "web_client_reads_as": reads_as})
    v["delivery_notification_cases"] = {"pins": "9 which messages are delivery notifications", "ticket": web_ticket,
                                        "cases": cases}

    # 5.4: payloads whose title or content is a str, and what else stock LXMF
    # takes. LXMF always writes a bin there, so these are packed and signed
    # here, then given to LXMF's own delivery code, run with a stand-in router.
    handed = []
    router = types.SimpleNamespace(
        delivery_destinations={bob_out.hash: types.SimpleNamespace(stamp_cost=None)},
        _enforce_stamps=False, ignored_list=[], has_message=lambda message_hash: False,
        delivered_transient_ids_lock=threading.Lock(), locally_delivered_transient_ids={},
        _LXMRouter__delivery_callback=handed.append)

    def kind(x):
        kinds = {bytes: "bin", str: "str", type(None): "nil", bool: "bool", int: "int", float: "float",
                 dict: "map", list: "array"}
        return kinds.get(type(x), type(x).__name__)

    def getter(get):
        try:
            return {"gives": get()}
        except Exception:
            return {"fails": True}

    p = umsgpack.packb
    t = T0 + 210
    long_text = "Hello, this is a str of more than 32 bytes"

    def shown(title, content, time=t):
        return {"time": time, "title": title, "content": content, "fields": 0}

    cases = []
    for i, (what, payload, web_client) in enumerate((
            ("a str title", p([t, "Grüße", b"Hello", {}]), shown("Grüße", "Hello")),
            ("a str content", p([t, b"", "Hello", {}]), shown("", "Hello")),
            ("both str, the content 32 bytes or more (d9)", p([t, "Hi", long_text, {}]), shown("Hi", long_text)),
            ("a nil title", p([t, None, b"Hello", {}]), shown("", "Hello")),
            ("an integer content", p([t, b"", 5, {}]), shown("", "")),
            ("a str time", p(["now", b"", b"Hello", {}]), shown("", "Hello", 0)),
            ("nil fields", p([t, b"", b"Hello", None]), shown("", "Hello")),
            ("fields that are an array", p([t, b"", b"Hello", []]), "not a message"),
            ("three elements", p([t, b"", b"Hello"]), "not a message"),
            ("an integer time", p([1764000000, b"", b"Hello", {}]), shown("", "Hello", 1764000000)),
            ("a msgpack timestamp (ext -1) as the time",
             b"\x94\xd6\xff" + struct.pack(">I", 1764000000) + p(b"") + p(b"Hello") + p({}), shown("", "Hello", 0)),
            ("a byte after the payload", p([t, b"", b"Hello", {}]) + b"\xc0", shown("", "Hello")),
            ("six elements: a stamp and one more", p([t, b"", b"Hello", {}, b"stamp", b"more"]), shown("", "Hello")),
            ("a map of four with the keys 0 to 3", p({0: t, 1: b"", 2: b"Hello", 3: {}}), "not a message"),
            ("not msgpack", b"\xc1", "not a message"))):
        # The hashed part as LXMF makes it: a payload with a fifth element is
        # hashed as its first four, packed again (5.2).
        hashed_payload = p(umsgpack.unpackb(payload)[:4]) if 0x95 <= payload[0] <= 0x9F else payload
        with I.step(f"payload-types/{i}", now=t):
            hashed = bob_out.hash + alice_in.hash + hashed_payload
            message_hash = RNS.Identity.full_hash(hashed)
            packed = hashed[:32] + alice.sign(hashed + message_hash) + payload
            handed.clear()
            taken = LXMF.LXMRouter.lxmf_delivery(router, packed, destination_type=RNS.Destination.SINGLE,
                                                 method=LXMessage.DIRECT)
        e = {"what": what, "packed": h(packed), "hash": h(message_hash)}
        if taken:
            got, = handed
            assert got.signature_validated and got.hash == message_hash, f"{what}: LXMF does not take it as sent"
            e["stock"] = {"hands_on": True, "keeps": [kind(got.timestamp), kind(got.title), kind(got.content)],
                          "fields": kind(got.fields), "title_as_string": getter(got.title_as_string),
                          "content_as_string": getter(got.content_as_string)}
        else:
            assert not handed
            e["stock"] = {"hands_on": False}
        e["web_client"] = web_client
        cases.append(e)
    v["payload_element_types"] = {
        "pins": "5.4 reading a message: the payloads stock LXMF takes, and how the web client reads them",
        "how": ("Each payload is packed by RNS's umsgpack, or written byte by byte where umsgpack would not "
                "write it so, and signed by Alice as LXMF signs a message, since LXMF itself only writes a "
                "float64 time and a bin title and content. Each is then given to LXMF's own delivery code "
                "(LXMRouter.lxmf_delivery, with a stand-in for the router). 'stock' is what LXMF did: whether "
                "it handed the message on, the kinds it kept for elements 0 to 2 and the fields, and what its "
                "title_as_string and content_as_string gave. 'web_client' is the reading of "
                "LXMF_BEHAVIOUR.md 5.4: the time, the title and the content, and the number of fields, or "
                "'not a message'."),
        "cases": cases}

    # 9: fields under keys written other than as a small integer, and what
    # stock LXMF finds under each. Written byte by byte, since LXMF writes only
    # small integer keys, and given to LXMF's own delivery code.
    remembered = []
    router.remember_ticket = lambda source_hash, entry: remembered.append(entry)
    router.save_available_tickets = lambda: None
    held_ticket = [int(t) + 86400, fixed("field-keys/ticket", 16)]
    image = ["webp", fixed("image", 24)]
    cases = []
    for i, (what, key, value, web_fields) in enumerate((
            ("the ticket under 0c", b"\x0c", held_ticket, [12]),
            ("the ticket under cc 0c, a uint 8", b"\xcc\x0c", held_ticket, [12]),
            ("the ticket under a uint 64", b"\xcf" + struct.pack(">Q", 12), held_ticket, [12]),
            ("the ticket under an int 64", b"\xd3" + struct.pack(">q", 12), held_ticket, [12]),
            ("the ticket under the float 64 12.0", b"\xcb" + struct.pack(">d", 12.0), held_ticket, []),
            ("the ticket under the float 32 12.0", b"\xca" + struct.pack(">f", 12.0), held_ticket, []),
            ("an image under the float 64 6.0", b"\xcb" + struct.pack(">d", 6.0), image, []),
            ("an image under the float 64 6.5", b"\xcb" + struct.pack(">d", 6.5), image, []),
            ("a value under true", b"\xc3", b"x", []),
            ("an image under the str 6", p("6"), image, []))):
        payload = b"\x94" + p(t) + p(b"") + p(b"Hello") + b"\x81" + key + p(value)
        with I.step(f"field-keys/{i}", now=t):
            hashed = bob_out.hash + alice_in.hash + payload
            message_hash = RNS.Identity.full_hash(hashed)
            packed = hashed[:32] + alice.sign(hashed + message_hash) + payload
            handed.clear()
            remembered.clear()
            assert LXMF.LXMRouter.lxmf_delivery(router, packed, destination_type=RNS.Destination.SINGLE,
                                                method=LXMessage.DIRECT), f"{what}: LXMF does not take it"
        got, = handed
        assert got.signature_validated and got.hash == message_hash, f"{what}: LXMF does not take it as sent"
        cases.append({"what": what, "packed": h(packed), "hash": h(message_hash),
                      "stock": {"finds": [n for n in (0, 1, 5, 6, 7, 12) if n in got.fields],
                                "remembers_the_ticket": bool(remembered)},
                      "web_client_fields": web_fields})
    v["field_keys"] = {
        "pins": "9 which keys are field numbers",
        "how": ("Each message has one field, under a key written byte by byte, and is given to LXMF's own "
                "delivery code (LXMRouter.lxmf_delivery, with a stand-in for the router). 'stock' is what "
                "LXMF found: the field numbers among 0, 1, 5, 6, 7 and 12 that its fields answer to, and "
                "whether it remembered the ticket. 'web_client_fields' is the field numbers the web client "
                "reads by LXMF_BEHAVIOUR.md 9."),
        "cases": cases}

    m = message("stamped", "A stamped message", T0 + 70, stamp_cost=STAMP_COST)
    workblock = LXStamper.stamp_workblock(m.message_id)
    assert LXStamper.stamp_valid(m.stamp, STAMP_COST, workblock)
    v["message_stamped"] = entry(m, "8.1 message stamps; 5.2 the hash leaves the stamp out",
                                 stamp=h(m.stamp), stamp_cost=STAMP_COST,
                                 stamp_value=LXStamper.stamp_value(workblock, m.stamp),
                                 workblock_rounds=LXStamper.WORKBLOCK_EXPAND_ROUNDS,
                                 workblock_sha256=h(hashlib.sha256(workblock).digest()))
    # 8.4 the stamp counts in the content size: 270 bytes of content would go
    # opportunistically, but with a 32-byte stamp the content size is 304, so
    # stock LXMF sends the message directly.
    m = message("stamped-goes-direct", "z" * 270, T0 + 75, method=LXMessage.OPPORTUNISTIC, stamp_cost=STAMP_COST)
    assert m.method == LXMessage.DIRECT and m.representation == LXMessage.PACKET
    workblock = LXStamper.stamp_workblock(m.message_id)
    assert LXStamper.stamp_valid(m.stamp, STAMP_COST, workblock)
    v["message_stamped_goes_direct"] = entry(
        m, "8.4 the stamp counts in the content size", desired_method="opportunistic",
        content_size_without_stamp=270, stamp=h(m.stamp), stamp_cost=STAMP_COST,
        workblock_rounds=LXStamper.WORKBLOCK_EXPAND_ROUNDS,
        workblock_sha256=h(hashlib.sha256(workblock).digest()))
    m = message("ticket-stamped", "Stamped with a ticket", T0 + 80, ticket=ticket)
    v["message_ticket_stamped"] = entry(m, "8.2 a ticket as a stamp", ticket=h(ticket), stamp=h(m.stamp))

    # 6.3 propagated, with a propagation stamp
    eph = x25519_key("propagated/ephemeral")
    m = message("propagated", "Through the node", T0 + 90, method=LXMessage.PROPAGATED, eph=eph)
    lxmf_data = m.packed[:16] + m._LXMessage__pn_encrypted_data
    assert m.transient_id == RNS.Identity.full_hash(lxmf_data)
    with I.step("propagation-stamp", now=T0 + 91, ticking=True):
        stamp = m.get_propagation_stamp(target_cost=STAMP_COST)
        m.propagation_stamp = stamp
        m.packed = None
        upload_time = I.now
        m.pack()
    validated = LXStamper.validate_pn_stamp(lxmf_data + stamp, STAMP_COST)
    assert validated[0] == m.transient_id
    opened = bob_in.decrypt(lxmf_data[16:])
    assert opened == m.packed[16:]
    v["message_propagated"] = entry(
        m, "6.3 propagated; 7.3 a fetched message; 8.3 propagation stamps",
        ephemeral_private_key=h(eph), lxmf_data=h(lxmf_data), transient_id=h(m.transient_id),
        propagation_stamp=h(stamp), propagation_stamp_cost=STAMP_COST,
        propagation_stamp_value=validated[2], propagation_workblock_rounds=LXStamper.WORKBLOCK_EXPAND_ROUNDS_PN,
        upload=h(m.propagation_packed), upload_time=upload_time)

    # 7 the /get request data, and the answers
    tid = m.transient_id
    v["propagation_get"] = {
        "pins": "7.5 fetching from a propagation node",
        "path": "/get", "path_hash": h(RNS.Identity.truncated_hash(b"/get")),
        "list_request": h(umsgpack.packb([None, None])),
        "list_answer": h(umsgpack.packb([tid])),
        "get_request": h(umsgpack.packb([[tid], [], LXMF.LXMRouter.DELIVERY_LIMIT])),
        "get_one_request_web_client": h(umsgpack.packb([[tid], None])),
        "get_answer": h(umsgpack.packb([lxmf_data])),
        "purge_request": h(umsgpack.packb([None, [RNS.Identity.full_hash(lxmf_data)]])),
        "errors": {"no_identity": 0xF0, "no_access": 0xF1, "invalid_stamp": 0xF5},
        "upload_refusal": h(umsgpack.packb([0xF5])),
    }
    # 2 payloads refused whole: how deeply a payload may nest. Each message is
    # packed by stock LXMF (whose msgpack recurses once per level, so the
    # recursion limit is raised while they are written); the depth of its
    # deepest value is known from how it is built, and whether it is refused
    # follows the description's rule. The check counts the depth again from
    # the bytes.
    def arrays(n, inner):
        for _ in range(n):
            inner = [inner]
        return inner

    def maps(n):
        inner = {}
        for _ in range(n):
            inner = {0: inner}
        return inner

    def tuples(n):
        inner = ()
        for _ in range(n):
            inner = (inner,)
        return inner

    nesting_limit = 493
    recursion = sys.getrecursionlimit()
    sys.setrecursionlimit(20000)
    try:
        nesting = []
        for i, (label, value, deepest) in enumerate((
            ("492 arrays nested in a field, the innermost empty", arrays(491, []), 493),
            ("493 arrays nested in a field, the innermost empty", arrays(492, []), 494),
            ("491 arrays nested in a field, the innermost holding 0", arrays(490, [0]), 493),
            ("492 arrays nested in a field, the innermost holding 0", arrays(491, [0]), 494),
            ("492 maps {0: ...} nested in a field, the innermost empty", maps(491), 493),
            ("493 maps {0: ...} nested in a field, the innermost empty", maps(492), 494),
            ("a map in a field whose one key is 491 nested arrays, the innermost empty", {tuples(490): 0}, 493),
            ("a map in a field whose one key is 492 nested arrays, the innermost empty", {tuples(491): 0}, 494),
            ("600 arrays nested in a field, the innermost empty", arrays(599, []), 601),
        )):
            with I.step(f"nesting/{i}", now=T0 + 100 + i):
                m = LXMessage(bob_out, alice_in, "", "", {0x77: value}, desired_method=LXMessage.DIRECT)
                m.pack()
            nesting.append({"what": label, "deepest": deepest, "refused": deepest > nesting_limit,
                            "packed": h(m.packed)})
    finally:
        sys.setrecursionlimit(recursion)
    v["payload_nesting"] = {
        "pins": "2 payloads refused whole: depth", "limit": nesting_limit,
        "counting": ("the payload at depth 0; its elements, the fields map among them, at 1; a field's key "
                     "and value at 2; anything in an array or a map, keys too, one deeper than it"),
        "cases": nesting,
    }

    # 4.1 whether a stock sender compresses for a recipient: its own decision,
    # made from the app data it remembers of the recipient's last announce
    cases = []
    for label, app_data in (
        ("the web client: [nil, nil, []]", umsgpack.packb([None, None, []])),
        ("a Distro Address: [nil, nil, [0xD0]]", umsgpack.packb([None, None, [0xD0]])),
        ("a stock client: [name, cost, [0]]", umsgpack.packb(["Bob".encode("utf-8"), STAMP_COST, [LXMFconst.SF_COMPRESSION]])),
        ("no app data", None),
        ("two elements: [name, nil]", umsgpack.packb(["Bob".encode("utf-8"), None])),
        ("element 2 not an array: [name, nil, nil]", umsgpack.packb(["Bob".encode("utf-8"), None, None])),
        ("the old form: the name alone", "Bob".encode("utf-8")),
    ):
        RNS.Identity.remember(fixed(f"compression/{label}", 32), bob_in.hash, bob.get_public_key(), app_data)
        with I.step(f"compression/{label}"):
            m = LXMessage(bob_out, alice_in, "x", "", {}, desired_method=LXMessage.DIRECT)
            m.determine_compression_support()
        assert m.auto_compress in (True, False)
        cases.append({"what": label, "app_data": h(app_data) if app_data is not None else None,
                      "stock_sender_compresses": m.auto_compress})
    v["sender_compression"] = {"pins": "4.1 what a stock sender compresses for", "cases": cases}

    # 2 str keys that are not UTF-8. No msgpack writer makes such a str, so
    # these payloads are written byte by byte. Whether stock LXMF refuses each
    # is stock's own verdict (RNS's msgpack reading it, as LXMF reads a
    # payload); whether the web client refuses it is the description's rule.
    def payload_with(custom_data):
        return (bytes([0x94, 0xCB]) + struct.pack(">d", T0 + 130) + bytes([0xC4, 0x00, 0xC4, 0x00])
                + bytes([0x81, 0xCC, 0xFC]) + custom_data)
    utf8_cases = []
    for what, custom_data, refused in (
        ("one str key that is not UTF-8", bytes([0x81, 0xA1, 0xFF, 0x01]), False),
        ("two different str keys, neither UTF-8", bytes([0x82, 0xA1, 0xFF, 0x01, 0xA1, 0xFE, 0x02]), True),
        ("a str key that is not UTF-8, and the empty str", bytes([0x82, 0xA1, 0xFF, 0x01, 0xA0, 0x02]), True),
        ("the same str key, not UTF-8, twice", bytes([0x82, 0xA1, 0xFF, 0x01, 0xA1, 0xFF, 0x02]), True),
        ("a str value that is not UTF-8", bytes([0x81, 0x01, 0xA1, 0xFF]), False),
    ):
        payload = payload_with(custom_data)
        try:
            umsgpack.unpackb(payload)
            stock_refuses = False
        except Exception as error:
            stock_refuses = type(error).__name__ == "InvalidStringException"
            assert stock_refuses, f"{what}: stock refused it for another reason ({error})"
        utf8_cases.append({"what": what, "payload": h(payload), "refused": refused, "stock_refuses": stock_refuses})
    v["invalid_utf8_keys"] = {"pins": "2 str keys that are not UTF-8", "cases": utf8_cases}

    # 4.1 how the web client reads a name. What it reads is what the web
    # client's own reader (Retichat-js lib/display_name.js at f550fce) makes of
    # each case; what stock LXMF reads is stock's own reading. The check reads
    # each name again by the rule as the description words it.
    prefix = alice_in.hash.hex()[:12]
    names = [
        ("a plain name", "Alice".encode(), "Alice"),
        ("spaces at both ends", "  Alice  ".encode(), "Alice"),
        ("a tab inside", "Al\tice".encode(), "Al ice"),
        ("a run of spaces, an em space among them", "A  \u2003 B".encode(), "A B"),
        ("a zero-width space inside", "Al\u200bice".encode(), "Alice"),
        ("a removed character between two spaces", "a \u200b b".encode(), "a b"),
        ("a right-to-left override first", "\u202eAlice".encode(), "Alice"),
        ("NEL (U+0085) first: white space, so a space, then dropped", "\u0085Bob".encode(), "Bob"),
        ("a control character (BEL) last", "Bob\u0007".encode(), "Bob"),
        ("a byte-order mark first", "\ufeffBob".encode(), "Bob"),
        ("70 characters, cut to 64", ("x" * 70).encode(), "x" * 64),
        ("cut to 64 it ends in a space, which is dropped", ("x" * 63 + " y").encode(), "x" * 63),
        ("cut to 64 it ends in U+200D, which is dropped", ("x" * 62 + "\U0001F468\u200d\U0001F469").encode(), "x" * 62 + "\U0001F468"),
        ("U+200C and U+200D inside are kept", "a\u200cb\u200dc".encode(), "a\u200cb\u200dc"),
        ("Anonymous Peer", "Anonymous Peer".encode(), None),
        ("ANONYMOUS PEER", "ANONYMOUS PEER".encode(), None),
        ("anonymous peer, with spaces to clean", "  anonymous   peer ".encode(), None),
        ("bytes that are not UTF-8", bytes([0x41, 0xFF, 0x42]), None),
        ("only a zero-width space", "\u200b".encode(), None),
        ("empty", b"", None),
        ("the old form, with the announcing address's own first 12 hex", f"Alice ({prefix})".encode(), "Alice"),
        ("the old form, its hex in capitals", f"Alice ({prefix.upper()})".encode(), "Alice"),
        ("the old form, with another address's hex", "Alice (0123456789ab)".encode(), "Alice (0123456789ab)"),
        ("square brackets", f"Alice [{prefix}]".encode(), f"Alice [{prefix}]"),
        ("nothing before the old ending", f"({prefix})".encode(), f"({prefix})"),
        ("two endings: only the last comes off", f"Alice (x) ({prefix})".encode(), "Alice (x)"),
        ("no space before the bracket", f"Alice({prefix})".encode(), f"Alice({prefix})"),
    ]
    cases = []
    level, RNS.loglevel = RNS.loglevel, RNS.LOG_CRITICAL  # stock logs a name it cannot decode
    for what, raw, reads in names:
        app_data = umsgpack.packb([raw, None, []])
        cases.append({"what": what, "app_data": h(app_data),
                      "stock_reads": LXMFconst.display_name_from_app_data(app_data), "web_client_reads": reads})
    RNS.loglevel = level
    v["name_cleaning"] = {"pins": "4.1 how the web client reads a name", "address": h(alice_in.hash), "cases": cases}

    # 4.1 what stock LXMF removes from a name, and trims off its ends. Each
    # Unicode scalar value c is read by stock in the name c+"a"+c+"b"+c: "ab"
    # means c is removed wherever it is, "a"+c+"b" that it is trimmed off the
    # ends, anything else would be a third way, which the assert refuses.
    removed, trimmed = [], []
    for cp in range(0x110000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        c = chr(cp)
        reads = LXMFconst.display_name_from_app_data(umsgpack.packb([(c + "a" + c + "b" + c).encode("utf-8"), None, []]))
        if reads == "ab":
            removed.append(cp)
        elif reads == "a" + c + "b":
            trimmed.append(cp)
        else:
            assert reads == c + "a" + c + "b" + c, f"U+{cp:04X}: stock reads {reads!r}"
    cases = []
    for what, app_data in (
        ("white space of three kinds at both ends", umsgpack.packb([" \t Alice 　".encode(), None, []])),
        ("U+001C to U+001F at the ends: trimmed", umsgpack.packb(["\x1c\x1dAlice\x1e\x1f".encode(), None, []])),
        ("U+001F inside: kept", umsgpack.packb(["Al\x1fice".encode(), None, []])),
        ("U+200B and U+FEFF at the ends: kept", umsgpack.packb(["​Alice﻿".encode(), None, []])),
        ("a control (BEL) at an end: kept", umsgpack.packb(["\x07Alice".encode(), None, []])),
        ("U+0000 removed wherever it is", umsgpack.packb(["Al\x00ice\x00".encode(), None, []])),
        ("U+0000 goes first, so the space behind it is trimmed", umsgpack.packb(["\x00 Alice".encode(), None, []])),
        ("white space inside: kept as it is", umsgpack.packb(["A \t　 B".encode(), None, []])),
        ("the old form, not an array: nothing removed or trimmed", " Alice\x00 ".encode()),
    ):
        cases.append({"what": what, "app_data": h(app_data), "stock_reads": LXMFconst.display_name_from_app_data(app_data)})
    v["stock_name_trimming"] = {
        "pins": "4.1 what stock LXMF removes from a name, and trims off its ends",
        "how": "each Unicode scalar value c in the name c+'a'+c+'b'+c, read by stock's display_name_from_app_data",
        "python": f"{sys.version_info.major}.{sys.version_info.minor}", "unicode": unicodedata.unidata_version,
        "removed_everywhere": [f"{cp:04X}" for cp in removed],
        "trimmed_off_the_ends": [f"{cp:04X}" for cp in trimmed],
        "cases": cases,
    }

    assert not I.stray, f"randomness drawn in background threads: {I.stray}"
    return v


# --------------------------------------------------------------------------
# Checking the vectors against LXMF_BEHAVIOUR.md, without RNS or LXMF
# --------------------------------------------------------------------------

def sha256(b):
    return hashlib.sha256(b).digest()


def unpack(b):
    return msgpack.unpackb(b, raw=False)


def hkdf(ikm, salt, length):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=b"").derive(ikm)


def token_open(key, token):
    mac = hmac.HMAC(key[:32], hashes.SHA256())
    mac.update(token[:-32])
    mac.verify(token[-32:])
    dec = Cipher(algorithms.AES(key[32:]), modes.CBC(token[:16])).decryptor()
    padded = dec.update(token[16:-32]) + dec.finalize()
    return padded[:-padded[-1]]


def open_to(identity_private, identity_hash, ciphertext):
    """RETICULUM_BEHAVIOUR §3.3, with the identity key."""
    prv = x25519.X25519PrivateKey.from_private_bytes(identity_private[:32])
    shared = prv.exchange(x25519.X25519PublicKey.from_public_bytes(ciphertext[:32]))
    return token_open(hkdf(shared, identity_hash, 64), ciphertext[32:])


def elements(payload):
    """The raw bytes of each element of a msgpack array of at most 15 elements."""
    assert 0x90 <= payload[0] <= 0x9F, "the payload is a fixarray"
    up = msgpack.Unpacker(raw=True)
    up.feed(payload[1:])
    out, pos = [], 1
    for _ in range(payload[0] & 0x0F):
        up.skip()
        end = 1 + up.tell()
        out.append(payload[pos:end])
        pos = end
    assert pos == len(payload)
    return out


def workblock(material, rounds):
    """8.1: HKDF of the material, 256 bytes, salted with the hash of the
    material and the round's number in msgpack, for each round."""
    return b"".join(hkdf(material, sha256(material + msgpack.packb(n)), 256) for n in range(rounds))


def stamp_ok(wb, stamp, cost):
    return int.from_bytes(sha256(wb + stamp), "big") <= (1 << (256 - cost))


def deepest(b):
    """The depth of the deepest value in the msgpack value b: b at 0, and
    anything in an array or a map (a key too) one deeper than it."""
    sizes = {0xC4: 1, 0xC5: 2, 0xC6: 4, 0xD9: 1, 0xDA: 2, 0xDB: 4}
    fixed_len = {0xC0: 0, 0xC2: 0, 0xC3: 0, 0xCA: 4, 0xCB: 8, 0xCC: 1, 0xCD: 2, 0xCE: 4, 0xCF: 8,
                 0xD0: 1, 0xD1: 2, 0xD2: 4, 0xD3: 8}
    left, pos, most = [], 0, 0
    while True:
        most = max(most, len(left))
        t, n = b[pos], 0
        if t <= 0x7F or t >= 0xE0:
            pos += 1
        elif t <= 0x8F:
            n, pos = 2 * (t & 0x0F), pos + 1
        elif t <= 0x9F:
            n, pos = t & 0x0F, pos + 1
        elif t <= 0xBF:
            pos += 1 + (t & 0x1F)
        elif t in fixed_len:
            pos += 1 + fixed_len[t]
        elif t in sizes:
            k = sizes[t]
            pos += 1 + k + int.from_bytes(b[pos + 1:pos + 1 + k], "big")
        elif t in (0xDC, 0xDD, 0xDE, 0xDF):
            k = 2 if t in (0xDC, 0xDE) else 4
            n = int.from_bytes(b[pos + 1:pos + 1 + k], "big") * (2 if t >= 0xDE else 1)
            pos += 1 + k
        else:
            raise AssertionError(f"deepest: no reading of {t:02x} here")
        if n:
            left.append(n)
            continue
        while left:
            left[-1] -= 1
            if left[-1]:
                break
            left.pop()
        if not left:
            assert pos == len(b)
            return most


WHITE_SPACE = (set(range(0x09, 0x0E)) | set(range(0x2000, 0x200B))
               | {0x20, 0x85, 0xA0, 0x1680, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000})


def name_removed(cp):
    return (cp <= 0x1F or cp == 0x7F or 0x80 <= cp <= 0x9F or 0x202A <= cp <= 0x202E
            or 0x2066 <= cp <= 0x2069 or cp in (0x200B, 0x200E, 0x200F, 0x2060, 0xFEFF))


def web_client_name(raw, address):
    """A name as LXMF_BEHAVIOUR.md §4.1 says the web client reads it."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    out, after_space = [], True
    for ch in text:
        cp = 0x20 if ord(ch) in WHITE_SPACE else ord(ch)
        if name_removed(cp):
            continue
        if cp == 0x20:
            if after_space:
                continue
            after_space = True
        else:
            after_space = False
        out.append(cp)
    out = out[:64]
    while out and out[-1] in (0x20, 0x200D):
        out.pop()
    name = "".join(map(chr, out))
    if not name or name.lower() == "anonymous peer":
        return None
    trim = "".join(map(chr, WHITE_SPACE))
    m = re.fullmatch(r"(.+) \(([0-9a-fA-F]{12})\)", name.strip(trim), re.S)
    if m and m.group(2).lower() == address[:12].lower():
        return m.group(1).strip(trim)
    return name


def web_client_payload(payload):
    """A payload as LXMF_BEHAVIOUR.md §5.4 says the web client reads it: its
    time, title, content and number of fields, or "not a message"."""
    up = msgpack.Unpacker(raw=False, ext_hook=lambda code, data: ("ext", code, data))
    up.feed(payload)
    try:
        els = up.unpack()   # one value; the bytes after it are not read
    except Exception:
        return "not a message"
    if not isinstance(els, list) or len(els) < 4:
        return "not a message"
    t, title, content, fields = els[:4]
    fields = {} if fields is None else fields
    if not isinstance(fields, dict):
        return "not a message"
    if isinstance(t, bool) or not isinstance(t, (int, float)) or (isinstance(t, int) and t > 2**63 - 1):
        t = 0

    def text(x):
        return x.decode("utf-8") if isinstance(x, bytes) else x if isinstance(x, str) else ""
    return {"time": t, "title": text(title), "content": text(content), "fields": len(fields)}


def web_client_field_numbers(payload):
    """The field numbers LXMF_BEHAVIOUR.md §9 says the web client reads in a
    payload's fields: its integer keys, of any width. A float key, even an
    integral one, is none, and so is any other key."""
    pairs = msgpack.unpackb(elements(payload)[3], raw=False, object_pairs_hook=list)
    return sorted(k for k, _ in pairs if type(k) is int)


def web_client_kind(payload):
    """What LXMF_BEHAVIOUR.md §9 says the web client takes a message for: a
    reaction, a delivery notification, or a message."""
    els = elements(payload)
    content, fields = unpack(els[2]), unpack(els[3])
    if isinstance(fields.get(0x40), dict):
        return "reaction"
    ticket = fields.get(0x0C)
    ours = ((isinstance(ticket, str) and re.fullmatch(r"[0-9a-f]{16}", ticket) is not None)
            or (isinstance(ticket, bytes) and len(ticket) == 8))
    if content in (b"", "") and not any(k in fields for k in (0x05, 0x06, 0x07)) and ours:
        return "notification"
    return "message"


def check(v):
    ids = {}
    for name in ("alice", "bob", "node"):
        e = v[f"identity_{name}"]
        prv = bytes.fromhex(e["private_key"])
        pub = (x25519.X25519PrivateKey.from_private_bytes(prv[:32]).public_key().public_bytes_raw()
               + ed25519.Ed25519PrivateKey.from_private_bytes(prv[32:]).public_key().public_bytes_raw())
        assert pub.hex() == e["public_key"] and sha256(pub)[:16].hex() == e["identity_hash"]
        ids[name] = (prv, pub, sha256(pub)[:16])
    a = v["addresses"]
    for key, name, aspect in (("alice_lxmf_delivery", "alice", "lxmf.delivery"), ("bob_lxmf_delivery", "bob", "lxmf.delivery"),
                              ("node_lxmf_propagation", "node", "lxmf.propagation")):
        assert sha256(sha256(aspect.encode())[:10] + ids[name][2])[:16].hex() == a[key], "3 addresses"
    alice_dest, bob_dest = bytes.fromhex(a["alice_lxmf_delivery"]), bytes.fromhex(a["bob_lxmf_delivery"])

    for ex in v["delivery_announce_data"]["examples"]:
        data = unpack(bytes.fromhex(ex["app_data"]))
        assert isinstance(data, list) and len(data) == 3
        name = data[0].decode("utf-8") if isinstance(data[0], bytes) else None
        assert name == ex["stock_reads"]["display_name"], "4.1 the name: stock reads only a bin"
        if "web_client_reads" in ex:
            assert isinstance(data[0], str) and data[0] == ex["web_client_reads"]["display_name"], "4.1 the web client reads a str too"
        assert data[1] == ex["stock_reads"]["stamp_cost"], "4.1 the stamp cost"
        assert (0x00 in data[2]) == ex["stock_reads"]["compression"], "4.1 compression support"
    for c in v["invalid_utf8_keys"]["cases"]:
        payload = bytes.fromhex(c["payload"])
        data = msgpack.unpackb(payload, raw=True, object_pairs_hook=list)
        assert len(data) == 4 and data[3][0][0] == 0xFC
        keys = []
        for key, _ in data[3][0][1]:
            if isinstance(key, bytes):
                try:
                    key = key.decode("utf-8")
                except UnicodeDecodeError:
                    key = ""
            keys.append(key)
        assert c["refused"] == (len(set(keys)) < len(keys)), "2 a str that is not UTF-8 is compared as the empty str: " + c["what"]
        assert c["stock_refuses"] is True
    nc = v["name_cleaning"]
    assert nc["address"] == a["alice_lxmf_delivery"]
    for c in nc["cases"]:
        data = unpack(bytes.fromhex(c["app_data"]))
        assert isinstance(data, list) and len(data) == 3 and isinstance(data[0], bytes)
        assert web_client_name(data[0], nc["address"]) == c["web_client_reads"], "4.1 the web client's reading: " + c["what"]
    st = v["stock_name_trimming"]
    assert st["removed_everywhere"] == ["0000"], "4.1 stock removes U+0000 wherever it is"
    trimmed = {int(x, 16) for x in st["trimmed_off_the_ends"]}
    assert trimmed == WHITE_SPACE | set(range(0x1C, 0x20)) and len(trimmed) == 29, "4.1 stock trims White_Space and U+001C to U+001F"
    for c in st["cases"]:
        b = bytes.fromhex(c["app_data"])
        if 0x90 <= b[0] <= 0x9F or b[0] == 0xDC:
            name = unpack(b)[0].decode("utf-8").replace("\x00", "")
            while name and ord(name[0]) in trimmed:
                name = name[1:]
            while name and ord(name[-1]) in trimmed:
                name = name[:-1]
        else:
            name = b.decode("utf-8")
        assert name == c["stock_reads"], "4.1 stock's reading of a name: " + c["what"]
    n = v["payload_nesting"]
    assert n["limit"] == 493
    for c in n["cases"]:
        packed = bytes.fromhex(c["packed"])
        assert packed[:16] == bob_dest and packed[16:32] == alice_dest
        hashed = packed[:32] + packed[96:]
        assert ed25519.Ed25519PublicKey.from_public_bytes(ids["alice"][1][32:]).verify(packed[32:96], hashed + sha256(hashed)) is None
        assert deepest(packed[96:]) == c["deepest"], "2 the depth, counted from the bytes"
        assert c["refused"] == (c["deepest"] > n["limit"]), "2 refused past depth 493"
    for c in v["sender_compression"]["cases"]:
        b = bytes.fromhex(c["app_data"]) if c["app_data"] else b""
        says_no = False
        if b and (0x90 <= b[0] <= 0x9F or b[0] in (0xDC, 0xDD)):
            d = unpack(b)
            says_no = len(d) >= 3 and isinstance(d[2], list) and 0 not in d[2]
        assert c["stock_sender_compresses"] == (not says_no), "4.1 only an element 2 without 0 stops compression"
    pn = unpack(bytes.fromhex(v["propagation_announce_data"]["app_data"]))
    assert len(pn) == 7 and pn[2] is True and pn[5][0] == v["propagation_announce_data"]["stock_reads"]["stamp_cost"]

    for key in ("message_opportunistic", "message_opportunistic_largest", "message_stamped_goes_direct", "message_direct_packet", "message_direct_resource", "message_with_fields",
                "message_reaction", "message_with_ticket", "message_stamped", "message_ticket_stamped",
                "message_propagated"):
        e = v[key]
        packed = bytes.fromhex(e["packed"])
        assert packed[:16] == bob_dest and packed[16:32] == alice_dest, "5 the destination, then the source"
        signature, payload = packed[32:96], packed[96:]
        els = elements(payload)
        assert len(els) in (4, 5)
        assert els[0][0] == 0xCB and unpack(els[0]) == e["timestamp"], "5.1 the time, a float64"
        assert els[1][0] in (0xC4, 0xC5, 0xC6) and unpack(els[1]).hex() == e["title"], "5.1 the title, bin"
        assert els[2][0] in (0xC4, 0xC5, 0xC6) and unpack(els[2]).hex() == e["content"], "5.1 the content, bin"
        assert isinstance(unpack(els[3]), dict), "5.1 the fields, a map"
        four = bytes([0x94]) + b"".join(els[:4])
        hashed = packed[:32] + four
        assert sha256(hashed).hex() == e["hash"], "5.2 the hash"
        assert ed25519.Ed25519PublicKey.from_public_bytes(ids["alice"][1][32:]).verify(signature, hashed + sha256(hashed)) is None
        content_size = len(payload) - 16
        if e["method"] == "opportunistic":
            assert content_size <= 295, "5.3 fits a packet to the destination"
        elif e["method"] == "direct":
            assert (content_size <= 319) == (e["representation"] == "packet"), "5.3 a link packet, or a Resource"
        if len(els) == 5:
            stamp = unpack(els[4])
            assert stamp.hex() == e["stamp"]
            if "stamp_cost" in e:
                wb = workblock(bytes.fromhex(e["hash"]), e["workblock_rounds"])
                assert sha256(wb).hex() == e["workblock_sha256"] and stamp_ok(wb, stamp, e["stamp_cost"]), "8.1 the stamp"
            else:
                assert stamp == sha256(bytes.fromhex(e["ticket"]) + bytes.fromhex(e["hash"]))[:16], "8.2 a ticket stamp"

    e = v["message_opportunistic"]
    raw = bytes.fromhex(e["packet"])
    assert raw[0] == 0x00 and raw[2:18] == bob_dest and raw[18] == 0x00
    assert open_to(ids["bob"][0], ids["bob"][2], raw[19:]) == bytes.fromhex(e["packed"])[16:], "6.1 the packet carries the message less its destination"

    e = v["message_stamped_goes_direct"]
    payload = bytes.fromhex(e["packed"])[96:]
    assert len(payload) - 16 == e["content_size_without_stamp"] + 34 > 295, "8.4 a 32-byte stamp adds 34 bytes"
    assert e["method"] == "direct" and e["representation"] == "packet", "8.4 the method is chosen with the stamp counted"

    e = v["message_opportunistic_largest"]
    raw, packed = bytes.fromhex(e["packet"]), bytes.fromhex(e["packed"])
    assert len(packed) - 112 == 295 and len(packed) - 16 == 391, "5.3 the most content, 391 bytes of plaintext"
    assert len(raw) == 499 and raw[0] == 0x00 and raw[2:18] == bob_dest, "5.3 a packet of 499 bytes, with one address"
    assert open_to(ids["bob"][0], ids["bob"][2], raw[19:]) == packed[16:], "6.1 the largest opportunistic packet"

    e = v["message_with_fields"]
    f = unpack(elements(bytes.fromhex(e["packed"])[96:])[3])
    assert f[0x05] == [["notes.txt", b"attachment bytes"]] and f[0x06][0] == "webp" and isinstance(f[0x06][1], bytes)
    assert f[0xD1] == {0: b"Alice"} and f[0x0C] == "0123456789abcdef", "9 fields"
    e = v["message_reaction"]
    f = unpack(elements(bytes.fromhex(e["packed"])[96:])[3])
    assert f[0x40] == {0x00: bytes.fromhex(e["reacts_to"]), 0x01: "\U0001F44D".encode()}, "9 a reaction"
    e = v["message_with_ticket"]
    f = unpack(elements(bytes.fromhex(e["packed"])[96:])[3])
    assert f[0x0C] == [e["ticket_expires"], bytes.fromhex(e["ticket"])], "8.2 the ticket field"

    alice_key = ed25519.Ed25519PublicKey.from_public_bytes(ids["alice"][1][32:])

    def as_received(e):
        packed = bytes.fromhex(e["packed"])
        assert packed[:16] == bob_dest and packed[16:32] == alice_dest, "5 the destination, then the source"
        payload = packed[96:]
        if 0x95 <= payload[0] <= 0x9F:
            hashed = packed[:32] + bytes([0x94]) + b"".join(elements(payload)[:4])
        else:
            hashed = packed[:32] + payload
        assert sha256(hashed).hex() == e["hash"], "5.2 the hash, of the payload as received"
        assert alice_key.verify(packed[32:96], hashed + sha256(hashed)) is None, "5.2 the signature"
        return payload

    for e in v["delivery_notification_cases"]["cases"]:
        assert web_client_kind(as_received(e)) == e["web_client_reads_as"], f"9 {e['what']}"
    assert web_client_kind(bytes.fromhex(v["message_reaction"]["packed"])[96:]) == "reaction", "9 a reaction"
    assert web_client_kind(bytes.fromhex(v["message_with_fields"]["packed"])[96:]) == "message", "9 a message"

    c = v["payload_element_types"]["cases"]
    for e in c:
        payload = as_received(e)
        assert web_client_payload(payload) == e["web_client"], f"5.4 {e['what']}"
        a_map = 0x80 <= payload[0] <= 0x8F
        assert (e["web_client"] != "not a message") == (e["stock"]["hands_on"] and not a_map), \
            f"5.4 the web client takes what stock takes, but a map: {e['what']}"
    assert any(e["stock"]["hands_on"] for e in c if 0x80 <= bytes.fromhex(e["packed"])[96] <= 0x8F), \
        "5.4 stock takes a map of four"
    assert c[0]["stock"]["keeps"][1] == "str" and c[0]["stock"]["title_as_string"] == {"fails": True}, \
        "5.4 stock keeps a str title as it came"
    assert c[1]["stock"]["keeps"][2] == "str" and c[1]["stock"]["content_as_string"] == {"gives": None}, \
        "5.4 stock keeps a str content as it came"
    assert c[6]["stock"]["fields"] == "map", "5.4 stock takes nil fields as none"

    fk = v["field_keys"]["cases"]
    for e in fk:
        assert web_client_field_numbers(as_received(e)) == e["web_client_fields"], f"9 {e['what']}"
    assert all(e["stock"] == {"finds": [12], "remembers_the_ticket": True} for e in fk[:6]), \
        "9 stock reads the ticket under any key equal to 12, a float's too"
    assert [e["stock"]["finds"] for e in fk[6:]] == [[6], [], [1], []], \
        "9 stock finds a field by Python's equality: 6.0 is 6, 6.5 none, true 1, a str none"

    e = v["message_propagated"]
    lxmf_data, stamp = bytes.fromhex(e["lxmf_data"]), bytes.fromhex(e["propagation_stamp"])
    assert lxmf_data[:16] == bob_dest
    assert open_to(ids["bob"][0], ids["bob"][2], lxmf_data[16:]) == bytes.fromhex(e["packed"])[16:], "6.3 encrypted to the recipient"
    tid = sha256(lxmf_data)
    assert tid.hex() == e["transient_id"], "6.3 the transient id"
    assert stamp_ok(workblock(tid, e["propagation_workblock_rounds"]), stamp, e["propagation_stamp_cost"]), "8.3 the propagation stamp"
    upload = bytes.fromhex(e["upload"])
    assert upload[:2] == bytes([0x92, 0xCB]), "6.3 the upload: [time, [messages]]"
    t, messages = unpack(upload)
    assert t == e["upload_time"] and messages == [lxmf_data + stamp]

    g = v["propagation_get"]
    assert bytes.fromhex(g["path_hash"]) == sha256(b"/get")[:16]
    assert unpack(bytes.fromhex(g["list_request"])) == [None, None]
    assert unpack(bytes.fromhex(g["list_answer"])) == [tid]
    assert unpack(bytes.fromhex(g["get_request"])) == [[tid], [], 1000]
    assert unpack(bytes.fromhex(g["get_one_request_web_client"])) == [[tid], None], "7.5 one message at a time"
    assert unpack(bytes.fromhex(g["get_answer"])) == [lxmf_data], "7.5 the node answers without the stamp"
    assert unpack(bytes.fromhex(g["purge_request"])) == [None, [tid]]
    assert unpack(bytes.fromhex(g["upload_refusal"])) == [0xF5]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="exit 1 if the JSON on disk differs")
    args = ap.parse_args()
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as work:
        vectors = build(work)
    check(vectors)
    doc = {
        "about": ("Byte-exact vectors for LXMF_BEHAVIOUR.md, made by stock LXMF "
                  f"{LXMF.__version__} and RNS {RNS.__version__} with fixed keys and randomness by "
                  "make_lxmf_vectors.py. All byte strings are hex. 'pins' names the sections each vector pins."),
        "lxmf_version": LXMF.__version__, "rns_version": RNS.__version__,
        "vectors": vectors,
    }
    text = json.dumps(doc, indent=1, ensure_ascii=False) + "\n"
    if args.check:
        with open(OUT_PATH) as f:
            if f.read() != text:
                print("lxmf_vectors.json differs from what LXMF makes now", file=sys.stderr)
                sys.exit(1)
        print("lxmf_vectors.json matches, and the description's rules hold")
    else:
        with open(OUT_PATH, "w") as f:
            f.write(text)
        print(f"wrote {OUT_PATH} ({len(text)} bytes); the description's rules hold")


if __name__ == "__main__":
    main()
