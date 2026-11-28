# Freebird changes by release

## Freebird has no production release

Independent cryptographic review blocks release publishing. The unreleased implementation includes these changes and tests:

- **Publicly verifiable Privacy Pass tokens** use the experimental RFC 9578 profile with one-use admission and durable redemption on a single instance.
- **Independent RFC vectors** check protocol values, and round-trip tests exercise the routers and loopback HTTP.
- **Offline key staging** prepares Issuer candidates and exports public SPKI without overwriting files.
- **Offline rotation** installs the Origin key first and schedules the Issuer at the same hour for one instance per role. Compare key status to confirm that the roles agree.
- **Offline retirement** removes superseded Issuer private material and Origin challenge and spend rows after the applicable safety boundaries. Permanent public-key tombstones prevent retired IDs from being reinstalled. Best-effort SQLite cleanup does not guarantee destruction or zeroization.
- **The RFC 9474 compatibility fork** pins stable RustCrypto RSA 0.10.0. `cargo audit` does not report the RSA release-candidate advisory against this pin. The fork and integration have not been independently reviewed.
- **Seven parser fuzz targets** completed their first campaign without failures. Bounded pruning removes expired replay state at the Origin, and an interoperability plan covers tests with independent implementations.
- **The single-host template** deploys nginx with TLS and systemd. A local HTTPS client mode pins the CA, and an end-to-end test exercises the proxy.
- **Bidirectional tests** use pinned TypeScript and Go implementations to exercise independent verification, redemption, replay, and negative cases.
- **Stopped recovery** invalidates credentials and rejects stale key histories. Cold-restore drills and commit and crash tests exercise the recovery rules.
- **Online provisioning** through `provision-live` lets the running Issuer create one-use invitations over a UID-restricted local control socket without downtime.
- **Optional ALTCHA admission** uses `init-issuer-pow` and the `pow` setting. A durable spend record limits each solved, signed challenge to one invitation, and recovery rotates proof-of-work state.
- **Browser access is separate from the puzzle.** The `browser_origin` setting, or the sixth `serve-issuer` argument, enables CORS for one page only. The puzzle routes depend on the `pow` setting, or on puzzle state in the positional form. A browser page can now use invitations or app-admission codes without a public puzzle. Starting with a browser origin and no puzzle state no longer fails.
- **The self-hosted browser demo** in `demo/web/` has an end-to-end TLS test in headless Chrome. The nginx template serves the demo with a strict CSP and rate-limits proof-of-work.
- **Application admission** uses a server-only endpoint, a daily cap per application, and application secrets that are stored as hashes. Operators manage keys over the control socket, and recovery revokes all keys.
- **The integration kit** uses nginx `auth_request` and the Origin to protect any application route. An optional scope that nginx sets binds tokens to one resource. The browser and server packages are unpublished.
- **One config file** (`/etc/freebird/freebird.conf`, a strict TOML subset) sets both names, the browser origin, admission switches, state directories, listeners, and service users. `serve-issuer --config` and `serve-origin --config` read it, and the systemd units no longer use an environment file.
- **Guided setup** writes the config file from seven questions, initializes both roles, transfers the genesis public key in process, pins the Origin's names, and gives each state directory to its service user. `render-nginx` writes the nginx file, including the demo's CSP and Issuer, from the same file.
- **The evaluation stack** in `deploy/container/` runs the Issuer, Origin, nginx, and demo with Docker Compose on loopback. It is for local evaluation only. No image is published.
- **The directory announces upcoming keys.** Following RFC 9578 Section 4, the Issuer lists its scheduled key first with `not-before`, then its current key without it. Freebird's clients and test harnesses choose the first key whose time has passed.
- **Origins follow the Issuer's directory.** `serve-origin --config` installs each announced key with at least `key_notice_hours` of notice and retires the superseded key at `S+420`, while it serves. Live and offline key changes share one transaction body, and live changes replace the in-memory schedule under the request lock.
- **Published key history.** The Issuer serves `/freebird/key-history`: every key that has started signing, in start order with a hash chain, so old tokens can be verified offline after rotation. The server package verifies the history and a token's signature offline.
- **One-command rotation.** `rotate` retires due keys, stages a key, installs it on the Origin first, schedules the Issuer at least `key_notice_hours` plus 15 minutes ahead, and writes a cold backup and `recovery-catalog.py` catalog under `backup_dir`. `retire` finishes a rotation. `freebird-rotate.service` and the hourly `freebird-retire.timer` stop both services for a few seconds only when work is due, which `rotation-due` decides from the key stores without stopping anything.
- **Origins can follow a remote Issuer.** A `roles = "origin"` configuration, written by `setup-origin`, initializes an Origin from a remote Issuer's directory over HTTPS, with Web PKI roots or one configured CA. `render-nginx` writes only the Origin's server blocks, and a systemd drop-in lets the Origin reach the Issuer.
