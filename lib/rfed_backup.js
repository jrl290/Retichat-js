/**
 * Backup, RFed's §7, for the web client: what a device keeps of it across
 * restarts, the choice of its backup node, and the decisions made over them
 * (RFed-spec-next RFed.md, "the standard" below, cited by its sections; the
 * design is app-links APPS-NEW-PROTOCOL-PLAN.md §7, "How each client does it
 * (stage 7)", "the plan" below).
 *
 * > See DESIGN_PRINCIPLES.md — must be considered on every reply.
 *
 * The aim is no single node whose loss cuts a device off (§7). Besides its
 * home node the device registers at a second node, its backup node, with a
 * silent hello (§7.1): that node keeps everything for the device, and
 * queues, pushes and wakes nothing for it. When the app cannot link to its
 * home node it activates that registration with an active hello and
 * `since`, and the backup serves it until home answers again; a silent
 * hello then makes it silent again (§7.3). No timer drives any of it: each
 * step follows an event, and a step that fails waits for the next one. What
 * the web does, and on which events, is app.js's (RnsClient, "Backup").
 *
 * Nothing here touches the network or lib/rns, at module load or after: the
 * state is kept through the `get` and `set` given (app.js's sGet and sSet,
 * JSON in localStorage), and the clock is given too. MIT, like the rest of
 * Retichat-js outside lib/rns.
 */

/** How old the hello that last brought the backup in step may grow before
 *  the next chance brings it in step again (the plan's §7: "or that hello
 *  is a day old or more"). A hello renews everything the device has
 *  registered at the node (§10): its subscriptions there live 30 days after
 *  it, its Distro registration and relays a year. */
export const IN_STEP_AGAIN_MS = 24 * 3600 * 1000;

/** The largest `since` a hello carries: a uint, which the web packs as at
 *  most 32 bits (lib/rfed.js hello). */
const SINCE_MAX = 0xffffffff;

/** What is kept across restarts (the plan's §7), by its storage key. */
export const KEY = Object.freeze({
    /** false when the user switched backup off; anything else is on, the default. */
    ON: "rfedBackupOn",
    /** The backup node the user chose (32 hex), or null: chosen automatically. */
    CHOSEN: "rfedBackupNode",
    /** The automatic choice once made (32 hex), or null. */
    AUTO: "rfedBackupAuto",
    /** The backup node whose registration this device activated, or null: silent. */
    ACTIVATED: "rfedBackupActivated",
    /** { node, at }: when this device last heard from its home node `node`,
     *  the last answer or push on its link there. */
    HOME_HEARD: "rfedHomeHeard",
    /** { node, channels, distros, relays, at }: what was last brought to the
     *  backup node `node` (its lists), and the time of that hello. */
    BROUGHT: "rfedBackupBrought",
    /** { node, key }: the backup node's public key (hex), from its announce. */
    PUBLIC_KEY: "rfedBackupPublicKey",
    /** { node, distro, at, appData }: the Distro's announce this device last
     *  handed in at the backup node `node` (§5.2's rules there). */
    DISTRO_ANNOUNCED: "rfedBackupDistroAnnounced",
});

const HEX32 = /^[0-9a-f]{32}$/;

/** `x` as a node's identity hash, 32 lowercase hex, or null. */
export function nodeHash(x) {
    const s = typeof x === "string" ? x.trim().toLowerCase() : "";
    return HEX32.test(s) ? s : null;
}

/**
 * Settings: why `text` cannot be saved as the backup RFed node beside the
 * home node `home`, or null when it can. Empty is automatic; anything else
 * is a node's identity hash, 32 hexadecimal characters, and not home's (the
 * plan's §7: the backup is never the home node).
 */
export function backupFieldRefusal(text, home) {
    const t = String(text ?? "").trim();
    if (t === "") return null;
    const node = nodeHash(t);
    if (!node) return "A backup RFed node is a node's identity hash, 32 hexadecimal characters. Leave it empty to have one chosen automatically.";
    if (node === String(home ?? "").trim().toLowerCase()) return "The backup RFed node must be another node than your RFed node.";
    return null;
}

/**
 * Whether an attempt at the home node that ended with no hello accepted
 * means home is down, as the app sees it (the plan's §7, "Over": its link
 * never came up, or closed before its hello was answered). A hello home
 * answered, with a refusal or in no form the standard gives, is an answer,
 * not a home that is down. An attempt this device's own connection lost
 * (its exchange reported the link request lost, or is down) says nothing of
 * home: the exchange's return re-drives the link.
 */
export function homeIsDown({ answered = false, lostByExchange = false, exchangeDown = false } = {}) {
    return !answered && !lostByExchange && !exchangeDown;
}

/** The lists of `own` ({ channels: [[hex, wake]], distros: [hex], relays:
 *  [[wake hex, bridge hex | null]] }) as one key that compares them as
 *  sets: the order a store keeps them in says nothing. */
function listsKey(own) {
    const lower = (h) => String(h).toLowerCase();
    const channels = (own?.channels ?? []).map(([c, w]) => `${lower(c)}:${w === true}`).sort();
    const distros = (own?.distros ?? []).map(lower).sort();
    const relays = (own?.relays ?? []).map(([w, b]) => `${lower(w)}>${b ? lower(b) : ""}`).sort();
    return JSON.stringify([channels, distros, relays]);
}

/** `own`'s lists as they are kept: plain arrays of hex. */
function keptLists(own) {
    return {
        channels: (own?.channels ?? []).map(([c, w]) => [String(c).toLowerCase(), w === true]),
        distros: (own?.distros ?? []).map((d) => String(d).toLowerCase()),
        relays: (own?.relays ?? []).map(([w, b]) => [String(w).toLowerCase(), b ? String(b).toLowerCase() : null]),
    };
}

/**
 * What this device keeps of its backup across restarts (the plan's §7), and
 * the decisions made over it. `get(key)` and `set(key, value)` keep JSON
 * values (null is nothing kept); `now()` is the clock, in ms.
 */
export class BackupState {

    constructor({ get, set, now = () => Date.now() }) {
        this._get = get;
        this._set = set;
        this._now = now;
    }

    /** Backup on, the default, or switched off by the user (§7: "Backup is
     *  on by default at both ends"; §7.3: with backup off the app registers
     *  at no second node). */
    get on() {
        return this._get(KEY.ON) !== false;
    }

    setOn(on) {
        this._set(KEY.ON, on !== false);
    }

    /** The backup node the user chose, or null: automatic. */
    get chosen() {
        return nodeHash(this._get(KEY.CHOSEN));
    }

    setChosen(node) {
        this._set(KEY.CHOSEN, nodeHash(node));
    }

    /** The automatic choice once made, or null. It is kept until the user
     *  changes it, or until the node answers `no_backup` (the plan's §7). */
    get auto() {
        return nodeHash(this._get(KEY.AUTO));
    }

    setAuto(node) {
        this._set(KEY.AUTO, nodeHash(node));
    }

    /** The backup node beside the home node `home` (the plan's §7): the
     *  user's choice, else the automatic one; never `home`; none (null)
     *  while backup is off. */
    node(home) {
        if (!this.on) return null;
        const node = this.chosen ?? this.auto;
        return node && node !== String(home ?? "").toLowerCase() ? node : null;
    }

    /** The backup node whose registration this device activated (§7.3), or
     *  null while it is silent. */
    get activated() {
        return nodeHash(this._get(KEY.ACTIVATED));
    }

    setActivated(node) {
        this._set(KEY.ACTIVATED, nodeHash(node));
    }

    /** This device heard from its home node `home` at `at`: an answer or a
     *  push on its link there, the time `since` counts from. */
    heardHome(home, at = this._now()) {
        const node = nodeHash(home);
        if (node) this._set(KEY.HOME_HEARD, { node, at });
    }

    /** When this device last heard from `home` (ms), or null when it never
     *  has (or only from another home node). */
    homeHeardAt(home) {
        const heard = this._get(KEY.HOME_HEARD);
        return heard && heard.node === nodeHash(home) && Number.isFinite(heard.at) ? heard.at : null;
    }

    /**
     * `since` for the hello that activates the backup registration (§3.2,
     * §7.3): the seconds since this device last heard from `home`, rounded
     * up so that nothing that arrived after that answer is left out (the
     * backup queues what arrived no earlier than `since` seconds before the
     * hello, §7.2), at most a uint32; null when it never heard from home,
     * which queues nothing.
     */
    since(home, at = this._now()) {
        const heard = this.homeHeardAt(home);
        if (heard === null) return null;
        return Math.min(SINCE_MAX, Math.max(0, Math.ceil((at - heard) / 1000)));
    }

    /** What was last brought to `node` ({ channels, distros, relays, at }),
     *  or null. */
    brought(node) {
        const last = this._get(KEY.BROUGHT);
        return last && last.node === nodeHash(node) && Number.isFinite(last.at) ? last : null;
    }

    /** `own`'s lists were brought to `node` by the hello said at `at`. */
    setBrought(node, own, at) {
        this._set(KEY.BROUGHT, { node: nodeHash(node), ...keptLists(own), at });
    }

    /**
     * Why `node` is to be brought in step with this device's own lists `own`
     * now, or null when it need not be (the plan's §7): nothing was brought
     * to it yet; the lists differ from what was last brought to it; or the
     * hello that brought them is a day old or more (IN_STEP_AGAIN_MS).
     */
    inStepDue(node, own, at = this._now()) {
        const last = this.brought(node);
        if (!last) return "nothing was brought to it yet";
        if (listsKey(last) !== listsKey(own)) return "this device's registrations differ from what was last brought to it";
        if (at - last.at >= IN_STEP_AGAIN_MS) return "the hello that last brought it in step is a day old or more";
        return null;
    }

    /** The backup node `node`'s public key (hex) as its announce last gave
     *  it, or null. */
    publicKey(node) {
        const kept = this._get(KEY.PUBLIC_KEY);
        return kept && kept.node === nodeHash(node) && typeof kept.key === "string" ? kept.key : null;
    }

    setPublicKey(node, key) {
        if (nodeHash(node) && typeof key === "string" && key.length === 128) this._set(KEY.PUBLIC_KEY, { node: nodeHash(node), key });
    }

    /** Why the Distro `distro`'s announce, saying `appData` (hex), is due at
     *  the backup node `node` although the node holds one (§5.2), or null:
     *  this device handed none in there, what it says changed since, or that
     *  was `againMs` ago or more. */
    distroAnnounceDue(node, distro, appData, againMs, at = this._now()) {
        const last = this._get(KEY.DISTRO_ANNOUNCED);
        if (!last || last.node !== nodeHash(node) || last.distro !== distro || !Number.isFinite(last.at)) {
            return "this device has handed none in at this node";
        }
        if (last.appData !== appData) return "what it says has changed";
        if (at - last.at >= againMs) return "a day or more since this device last handed one in";
        return null;
    }

    setDistroAnnounced(node, distro, appData, at = this._now()) {
        this._set(KEY.DISTRO_ANNOUNCED, { node: nodeHash(node), distro, at, appData });
    }
}

/** `a` is nearer than `b`: fewer hops, a node whose hops are not known
 *  counting after every node whose hops are; then the one heard first. */
function nearer(a, b) {
    const ha = a.hops ?? Infinity;
    const hb = b.hops ?? Infinity;
    return ha !== hb ? ha < hb : a.first < b.first;
}

/**
 * The nodes whose `rfed.link` announce this connection heard (§2), for the
 * automatic choice of a backup and for the links to a node that is not the
 * one in use (§7.3). Each by its identity hash (hex), with what its announce
 * says (`announce`, lib/rfed.js readNodeAnnounce: { name, cost, version,
 * backup }; its `name` and `backup` at hand), whether a device of the
 * standard may use it (`usable`: version 3), its `hops` (the announce's hop
 * count as it arrived; null when not known), its public key (hex), the
 * announce as heard (`event`, for the held link to open on when the node
 * becomes the one in use) and the order it was first heard in.
 */
export class NodesHeard {

    constructor() {
        this._nodes = new Map();
        this._heard = 0;
    }

    /** `node`'s announce heard. Returns its entry. A node heard again keeps
     *  its place in the order and takes what this announce says. */
    hear(node, { announce = null, usable = false, hops = null, key = null, event = null } = {}) {
        const known = this._nodes.get(node);
        const entry = {
            node,
            announce,
            name: announce?.name ?? "",
            backup: announce?.backup === true,
            usable: usable === true,
            hops: Number.isInteger(hops) && hops >= 0 ? hops : null,
            key: key ?? known?.key ?? null,
            event: event ?? known?.event ?? null,
            first: known?.first ?? this._heard++,
        };
        this._nodes.set(node, entry);
        return entry;
    }

    get(node) {
        return this._nodes.get(node) ?? null;
    }

    clear() {
        this._nodes.clear();
        this._heard = 0;
    }

    /**
     * The automatic choice of a backup (§7.3, "the nearest other node whose
     * announce says backup"; the plan's §7): among the nodes heard whose
     * announce says version 3 and backup, other than `home` and those in
     * `exclude` (refused `no_backup` in this connection), the one with the
     * fewest hops, then the first heard. null when there is none: the first
     * such announce is then the event that makes it.
     */
    choose(home, exclude = []) {
        let best = null;
        for (const entry of this._nodes.values()) {
            if (!entry.usable || !entry.backup || entry.node === home || exclude.includes(entry.node)) continue;
            if (!best || nearer(entry, best)) best = entry;
        }
        return best;
    }
}

/**
 * One run at a time, and a change during a run asks for one more after it
 * (the plan's §7, of the backup brought in step). `ask(why)` starts
 * `run(why)` when none is under way; while one is, it records that one more
 * is wanted, which starts when the one under way ends, and every ask made
 * meanwhile is covered by that one (the first one's `why` names it). A run
 * that rejects is said (`log`), and nothing runs again on its account.
 * `ask` resolves when the run that covers it has ended.
 */
export class OneRunAtATime {

    constructor(run, { log = console, what = "run" } = {}) {
        this._run = run;
        this._log = log;
        this._what = what;
        this._running = null;
        this._again = null;
    }

    /** Whether a run is under way. */
    get busy() {
        return this._running !== null;
    }

    ask(why) {
        if (this._running) {
            if (!this._again) {
                let done;
                const covered = new Promise((resolve) => { done = resolve; });
                this._again = { why, covered, done };
            }
            return this._again.covered;
        }
        return this._start(why);
    }

    _start(why) {
        const running = (async () => {
            try {
                await this._run(why);
            } catch (e) {
                this._log.error(`[retichat] ${this._what} failed: ${e?.message ?? e}`);
            }
        })();
        this._running = running;
        return running.then(() => {
            this._running = null;
            const again = this._again;
            this._again = null;
            if (again) this._start(again.why).then(again.done);
        });
    }
}
