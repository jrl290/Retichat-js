/**
 * DistroManager — Distro identity management for Retichat Web.
 *
 * A Distro identity is a shared LXMF identity that multiple devices use
 * to receive fanout messages. One device generates the identity and
 * shares it with others via encrypted LXMF transfer or QR code URI.
 *
 * URI format: rfed-distro-private-key://<128_hex_chars>
 *   - 64-byte private key (X25519_priv 32 || Ed25519_priv 32)
 *   - Public key is derived from private key on import
 *
 * Security model:
 *   - Private key never displayed to user
 *   - Stored in localStorage (browser secure storage)
 *   - Transferred encrypted via LXMF or ephemeral QR code
 */

import { Identity } from "./reticulum/identity.js";
import { fromHex, toHex } from "./reticulum/bytes.js";
import { addressHexOf } from "./hashes.js";
import { openStoredKey } from "./stored_keys.js";

const DISTRO_ID_KEY = "retichat_distro_identity";
// Named for what it carries. The old "rfed-distro-id://" read like a public
// identifier; this is the private key itself, and the scheme should say so.
const DISTRO_URI_SCHEME = "rfed-distro-private-key://";
const LEGACY_URI_SCHEME = "rfed-distro-id://";

const DistroManager = {
    _identity: null,
    _listeners: [],
    /** Why the Distro identity stored here could not be opened (init()), or null. */
    loadError: null,
    /** Where it is kept: the session's storage, which app.js gives it
     *  (LXMF_BEHAVIOUR.md §11.1); the page's localStorage when none is given. */
    storage: null,
    get _store() { return this.storage ?? globalThis.localStorage; },

    /**
     * Initialize from stored identity. Asynchronous, as making an identity
     * from its key is (lib/reticulum, WebCrypto). A key stored here that
     * does not open, for any reason, is left exactly as it is (James,
     * 2026-11-30: a load failure never erases or replaces a stored key):
     * `loadError` says why, and the app shows that (App.start).
     */
    async init() {
        this.loadError = null;
        let stored;
        try {
            stored = this._store.getItem(DISTRO_ID_KEY);
        } catch (e) {
            this.loadError = `what is stored here cannot be read (${e?.message || e})`;
            return;
        }
        const opened = await openStoredKey(stored);
        if (opened.identity) this._identity = opened.identity;
        else if (opened.why) {
            console.warn("[distro] The Distro identity stored here could not be opened, and is left as it is:", opened.why);
            this.loadError = opened.why;
        }
    },

    /**
     * Check if a distro identity is loaded.
     */
    get has() { return this._identity !== null; },

    /**
     * Get the distro identity hash (16 bytes hex).
     */
    get hash() { return this._identity ? this._identity.hashHex : null; },

    /**
     * Get the distro identity public key (64 bytes hex).
     */
    get pubKey() { return this._identity ? toHex(this._identity.publicKey) : null; },

    /**
     * Get the distro identity's lxmf.delivery destination hash.
     */
    get lxmfDeliveryHash() {
        if (!this._identity) return null;
        return addressHexOf(this._identity.publicKey, "lxmf.delivery");
    },

    /**
     * Generate a new distro identity.
     * Returns the identity hash.
     */
    async generate() {
        this._identity = await Identity.create();
        this._save();
        this._notify();
        return this.hash;
    },

    /**
     * Import a distro identity from a private key hex string.
     * @param {string} hex - 128 hex characters (64 bytes)
     * @returns {string} The identity hash
     */
    async importHex(hex) {
        if (hex.length !== 128) {
            throw new Error("Private key must be exactly 128 hex characters");
        }
        this._identity = await Identity.fromPrivateKey(fromHex(hex));
        this._save();
        this._notify();
        return this.hash;
    },

    /**
     * Import from a rfed-distro-private-key:// URI.
     * The legacy rfed-distro-id:// scheme is still accepted on import so a
     * key copied from an older build is not stranded.
     * @param {string} uri - The full URI
     * @returns {string} The identity hash
     */
    async importUri(uri) {
        for (const scheme of [DISTRO_URI_SCHEME, LEGACY_URI_SCHEME]) {
            if (uri.startsWith(scheme)) return this.importHex(uri.slice(scheme.length));
        }
        throw new Error(`URI must start with ${DISTRO_URI_SCHEME}`);
    },

    /**
     * Export the identity as a rfed-distro-private-key:// URI.
     *
     * Not surfaced in the UI: device-to-device transfer goes over encrypted
     * LXMF (see _sendDistroViaLxmf). Kept for import round-tripping and for
     * the headless harness.
     * @returns {string} The URI
     */
    exportUri() {
        if (!this._identity) throw new Error("No distro identity");
        return DISTRO_URI_SCHEME + this.exportHex();
    },

    /**
     * Export the public contact as an lxma:// URI (public — share freely).
     *
     * The hash in an lxma:// URI is the *delivery destination* hash — that is
     * what a sender addresses packets to and what it feeds to `requestPath()`.
     * This used to emit the identity hash, which is a different value and
     * routes nowhere; senders who pasted it never reached the distro.
     *
     * @returns {string} The URI
     */
    exportLxmaUri() {
        if (!this._identity) throw new Error("No distro identity");
        const pubKey = toHex(this._identity.publicKey);
        return `lxma://${this.lxmfDeliveryHash}:${pubKey}`;
    },

    /**
     * Export the private key as hex.
     * @returns {string} 128 hex characters
     */
    exportHex() {
        if (!this._identity) throw new Error("No distro identity");
        return toHex(this._identity.privateKey);
    },

    /**
     * Forget the current distro identity.
     */
    forget() {
        this._identity = null;
        this._store.removeItem(DISTRO_ID_KEY);
        this._notify();
    },

    /**
     * Get the identity object for signing/encryption.
     * @returns {Identity}
     */
    get identity() { return this._identity; },

    /**
     * Register a callback for identity changes.
     */
    onChange(fn) {
        this._listeners.push(fn);
        fn(this.has ? { hash: this.hash, pubKey: this.pubKey } : null);
    },

    _notify() {
        const state = this.has ? { hash: this.hash, pubKey: this.pubKey } : null;
        this._listeners.forEach(fn => fn(state));
    },

    _save() {
        this._store.setItem(DISTRO_ID_KEY, toHex(this._identity.privateKey));
    },
};

export default DistroManager;
