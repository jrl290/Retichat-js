# SPDX-License-Identifier: MIT
# Copyright (c) 2026 jrl290
#
# The stock LXMF peer of the LXMF end-to-end run (lxmf-tests/e2e/run.js). It
# uses only LXMF's and RNS's public API, as an application would: one
# delivery address, which sends and receives in every way, and syncs from the
# propagation node. Commands come as JSON lines on stdin; what happens goes
# out as JSON lines on stdout.
#
#   python -I peer.py <work folder> <rnsd's TCP port>

import hashlib
import json
import os
import sys
import threading
import time

import RNS
import LXMF

out_lock = threading.Lock()


def say(event, **fields):
    with out_lock:
        sys.stdout.write(json.dumps({"event": event, **fields}) + "\n")
        sys.stdout.flush()


def describe(value):
    """A field value as JSON can carry it: bytes as hex, with a mark."""
    if isinstance(value, (bytes, bytearray)):
        return {"bin": bytes(value).hex()}
    if isinstance(value, dict):
        return {str(k): describe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [describe(v) for v in value]
    return value


def main():
    work, tcp_port = sys.argv[1], int(sys.argv[2])
    rns_dir = os.path.join(work, "rns")
    os.makedirs(rns_dir, exist_ok=True)
    with open(os.path.join(rns_dir, "config"), "w") as f:
        f.write(
            "[reticulum]\n  enable_transport = False\n  share_instance = No\n"
            "[logging]\n  loglevel = 3\n"
            "[interfaces]\n  [[To rnsd]]\n    type = TCPClientInterface\n    enabled = yes\n"
            f"    target_host = 127.0.0.1\n    target_port = {tcp_port}\n"
        )
    RNS.Reticulum(configdir=rns_dir, loglevel=RNS.LOG_WARNING)
    deadline = time.time() + 20
    while not any(getattr(i, "online", False) for i in RNS.Transport.interfaces):
        if time.time() > deadline:
            say("error", message="the TCP interface to rnsd never came online")
            return 1
        time.sleep(0.05)

    identity = RNS.Identity()
    router = LXMF.LXMRouter(identity=RNS.Identity(), storagepath=os.path.join(work, "lxmf"))
    me = router.register_delivery_identity(identity, display_name="Stock peer")
    sent = {}

    def on_message(message):
        content = message.content or b""
        say(
            "message",
            hash=message.hash.hex(),
            source=message.source_hash.hex(),
            length=len(content),
            content=content.hex() if len(content) <= 600 else None,
            sha256=hashlib.sha256(content).hexdigest(),
            title=(message.title or b"").hex(),
            fields=describe(message.fields or {}),
            signature_validated=bool(message.signature_validated),
            method=message.method,
        )

    router.register_delivery_callback(on_message)

    class Announces:
        def __init__(self, aspect, event):
            self.aspect_filter = aspect
            self.event = event
            self.receive_path_responses = True

        def received_announce(self, destination_hash, announced_identity, app_data):
            say(self.event, destination=destination_hash.hex(), app_data=app_data.hex() if app_data else None)

    RNS.Transport.register_announce_handler(Announces("lxmf.propagation", "node_announce"))
    RNS.Transport.register_announce_handler(Announces("lxmf.delivery", "delivery_announce"))

    say(
        "ready",
        rns=RNS.__version__,
        lxmf=LXMF.__version__,
        max_opportunistic=LXMF.LXMessage.ENCRYPTED_PACKET_MAX_CONTENT,
        destination=me.hash.hex(),
        identity=identity.hash.hex(),
    )

    def recipient(hex_hash):
        h = bytes.fromhex(hex_hash)
        ident = RNS.Identity.recall(h)
        if ident is None:
            RNS.Transport.request_path(h)
            deadline = time.time() + 15
            while ident is None and time.time() < deadline:
                time.sleep(0.1)
                ident = RNS.Identity.recall(h)
        if ident is None:
            raise RuntimeError("the recipient's identity is not known")
        return RNS.Destination(ident, RNS.Destination.OUT, RNS.Destination.SINGLE, "lxmf", "delivery")

    methods = {"opportunistic": LXMF.LXMessage.OPPORTUNISTIC, "direct": LXMF.LXMessage.DIRECT, "propagated": LXMF.LXMessage.PROPAGATED}
    fields_by_name = {
        "attachment_and_image": {0x05: [["peer-notes.txt", b"attachment from the stock peer"]], 0x06: ["webp", bytes(range(24))]},
    }

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            cmd = json.loads(line)
            what = cmd["cmd"]
            if what == "announce":
                router.announce(me.hash)
                say("announced")
            elif what == "stamp_cost":
                # LXMF_BEHAVIOUR.md §8.4: the peer asks a stamp of this cost in
                # its announce, and drops a message without a good one.
                cost = cmd.get("cost")
                router.set_inbound_stamp_cost(me.hash, cost)
                if cost:
                    router.enforce_stamps()
                else:
                    router.ignore_stamps()
                router.announce(me.hash)
                say("stamp_cost", cost=cost)
            elif what == "set_node":
                router.set_outbound_propagation_node(bytes.fromhex(cmd["destination"]))
                say("node_set")
            elif what == "send":
                content = bytes.fromhex(cmd["content"]) if "content" in cmd else (cmd.get("text", "") * cmd.get("repeat", 1)).encode()
                message = LXMF.LXMessage(
                    recipient(cmd["to"]),
                    me,
                    content,
                    cmd.get("title", ""),
                    fields=fields_by_name.get(cmd.get("fields")),
                    desired_method=methods[cmd["method"]],
                    include_ticket=bool(cmd.get("include_ticket", False)),
                )
                tag = cmd.get("tag", "")

                def delivered(m, tag=tag):
                    say("delivered", tag=tag, hash=m.hash.hex(), method=m.method)

                def failed(m, tag=tag):
                    say("failed", tag=tag, hash=m.hash.hex() if m.hash else None, state=m.state)

                message.register_delivery_callback(delivered)
                message.register_failed_callback(failed)
                router.handle_outbound(message)
                sent[tag] = message
                say("sending", tag=tag, hash=message.hash.hex() if message.hash else None, length=len(content))
            elif what == "state":
                m = sent.get(cmd["tag"])
                say("state", tag=cmd["tag"], state=m.state if m else None, method=m.method if m else None, representation=getattr(m, "representation", None))
            elif what == "sync":
                router.request_messages_from_propagation_node(identity)
                say("syncing")
            elif what == "quit":
                break
            else:
                say("error", message=f"unknown command {what}")
        except Exception as e:
            say("error", message=f"{type(e).__name__}: {e}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
