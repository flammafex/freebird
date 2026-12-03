# The browser demo exchanges a solved puzzle for an invitation.

Solve an [ALTCHA](https://altcha.org/) proof-of-work puzzle in the browser to
request one invitation. The Issuer exchanges the proof for the invitation,
and the page uses it to obtain and redeem one RFC 9578 type-2 token. This
experimental demo offers optional open admission on the
[single-host deployment](deployment.md). Do not use it in production.
Operators can also issue invitations with `provision` and `provision-live`.

Proof-of-work raises the cost of collecting tokens by requiring a puzzle
for each invitation. A client with enough computing power can solve many
puzzles. Use proof-of-work to raise the cost of repeated requests, not to
establish a person's identity or uniqueness.

## nginx serves the page and the Issuer verifies proofs.

The browser uses the page and these routes to obtain and spend a token:

| Page or route | Behavior |
|---|---|
| `demo/web/` | nginx serves the static page on the Origin host. The page runs the self-hosted ALTCHA widget 3.6.0 and `@cloudflare/privacypass-ts` 0.9.0 in the browser. |
| `GET /freebird/pow/challenge` | The Issuer returns a signed ALTCHA v2 challenge that is valid for 300 seconds. The challenge uses PBKDF2/SHA-256 and HMAC-SHA-256. |
| `POST /freebird/pow/admission` | The Issuer verifies `{"payload": …}`, records the challenge as spent, and provisions one invitation. It returns 403 for invalid, expired, or reused proofs and 429 when busy. |
| `/private-token/issue` | The page uses the standard issuance route and sends the invitation as `Freebird-Admission`. |
| `/private-token/protected` | The page uses the standard Origin redemption route, which returns 401 on replay. |

The Issuer commits the record of the spent challenge before it creates an
invitation. If creation fails, the proof remains spent. Each solved challenge
yields at most one invitation, and each invitation permits at most one
signing attempt.

The page runs Privacy Pass in JavaScript because browsers do not implement
it natively. The Issuer allows cross-origin requests only from the
configured browser origins. Browser access and the puzzle are separate
switches: a page can call the Issuer without the puzzle, and the puzzle never
enables cross-origin access.

The demo uses only the pinned TypeScript library's type-2 RSA path.
The library carries the `sjcl` ECC advisory
[GHSA-2w8x-224x-785m](https://github.com/advisories/GHSA-2w8x-224x-785m),
which can affect other uses of the library.

## Enable the puzzle routes and serve the demo page.

Turn on the puzzle and browser access in the config file, then deploy the
static page on the Origin host. The demo needs both switches:

1. **Answer yes to the puzzle and set the browser origin** when `setup` asks.
   Use the demo page's exact origin, normally `https://<origin_name>`, with
   no path. For an existing deployment, stop the Issuer, create the puzzle
   state, and edit `/etc/freebird/freebird.conf`:

    ```sh
    runuser -u freebird-issuer -- "$bin" init-issuer-pow "$issuer"
    # In /etc/freebird/freebird.conf:
    #   pow = true
    #   browser_origin = "https://origin.example.org"
    ```

    `init-issuer-pow` creates `pow-key` and `pow.sqlite` and fails if either
    file already exists. The Issuer refuses to start if `pow = true` and
    either file is missing or malformed. With `pow = false`, the puzzle routes
    return 404 even if the files exist. Without `browser_origin`, the Issuer
    sends no CORS headers.

2. **Build and install the static page** so that nginx can serve it from
   the Origin's web root. Copy only the contents of `dist/`:

    ```sh
    cd demo/web
    npm ci --ignore-scripts && npm run build
    install -d -m 0755 /var/www/freebird-demo
    cp -R dist/. /var/www/freebird-demo/
    ```

3. **Render the nginx file again** with
   `"$bin" render-nginx /etc/freebird/freebird.conf > /etc/nginx/conf.d/freebird.conf`.
   The rendered file adds the puzzle routes, sets the page's
   `freebird-issuer` meta tag with `sub_filter`, and allows the Issuer in the
   page's `Content-Security-Policy`. It limits `/freebird/pow/` to 10
   requests per minute per client address with a burst of 5 and forwards the
   CORS headers that the Issuer checks. Run `nginx -t`, reload nginx, and
   start the Issuer.

An Issuer started without a config file enables the puzzle from its state
instead, as the
[local runner](quick-start.md#serve-the-directory-and-challenge-over-loopback-http)
explains.

The page keeps the invitation and token in memory only. It uses no cookies
or browser storage and sends no requests to third parties.

### One puzzle can buy several tokens.

With `batch_size` above 1, `render-nginx` tells the page how many tokens one admission buys. The page then turns each solved puzzle into that many tokens, keeps the unused ones in the browser package's `MemoryTokenStore`, in memory only, and redeems the next one on each click. It asks for a new puzzle when they run out. A page reload discards the unused tokens.

### A puzzle can be bound to a scope.

With `public_metadata = true`, a client can ask for a puzzle for one scope by sending a `Freebird-Scope` header with the challenge request, and `admissionFromPow` with `{ scope }` returns a code for that scope. The scope is signed into the puzzle, so the client cannot change it after solving. A scoped puzzle proves only the work done, not that the solver is eligible for the scope.

### Programs outside a browser can solve the puzzle.

A command-line tool or a Node.js service can obtain an admission code through the puzzle with `admissionFromPuzzle` from the [browser package](https://github.com/flammafex/freebird/blob/main/packages/freebird-client/README.md). It fetches a challenge, calls a solver that you supply, and exchanges the solution for a code. The headless solver in the pinned `altcha` package works in Node.js as well as in browsers; in Node.js, use 22.20, 24.5, or later, because the Issuer accepts only hybrid post-quantum TLS. Solving takes a few seconds on one core.

This adds no new capability for attackers: the puzzle's algorithm is public, and anyone could already solve it outside a browser.

## The Issuer counts how fast puzzles are solved.

Proof-of-work only raises the cost of collecting admissions, and graphics cards solve this puzzle far faster than browsers do. To show whether that is happening, the Issuer logs one line for each UTC hour in which it accepted or refused any proof:

```text
pow stats: hour 1764547200 accepted 42 (0s 3, 1s 6, 2-5s 25, 6-30s 7, 31-300s 1) refused 2
```

`hour` is the Unix time at which the hour started. Each accepted proof is counted by the whole seconds between the challenge's issue and its redemption, which include the user's waiting and network time. `refused` counts proofs refused with 403: invalid, expired, or reused proofs, and scoped proofs that the Issuer cannot accept. Requests refused because the Issuer is busy are not counted. The Issuer keeps only these counters: no addresses, scopes, challenge IDs, or times for individual proofs. It writes the line within about a minute after the hour ends, and a restart loses the counts for the current hour.

Read the counts as a pattern, not as individual events. A browser sometimes finds a solution in its first few trials, so a few solves in under two seconds are normal. A sustained rise in the share of solves counted at 0 or 1 seconds, together with more solves overall, suggests automated solving on fast hardware. At that point, consider the levers in the [roadmap](roadmap.md), such as a memory-hard puzzle, and cheaper ones first: keep `batch_size` at 1 for puzzle admissions, scope puzzles, or prefer [app admission](app-admission.md).

## Recovery invalidates outstanding puzzles.

Back up `pow-key` and `pow.sqlite` with the Issuer state directory. During
[stopped recovery](recovery.md), `recover-issuer-admission` rotates `pow-key`
and clears the table of spent challenges. The Issuer then rejects exchanges
for challenges issued before the restore.

## Tests check proof exchange and token replay.

Run these tests to check the Issuer and browser flows:

- Run `python3 scripts/test-pow.py` to check **one invitation per solved
  challenge** against a real Issuer. The test requests and solves a challenge,
  checks that replay returns 403, and verifies CORS for the configured origin
  only. It also checks that browser access without puzzle state leaves the
  puzzle routes unrouted, and that the puzzle works without browser access.
- Run `python3 scripts/test-browser-demo.py` to check **issuance and
  redemption in Chrome** through nginx TLS with a real Issuer and Origin.
  The test runs headless, solves a puzzle, and checks for access 200 and
  replay 401. It verifies that there are no console errors, CSP violations,
  or requests outside the two hosts. It requires nginx, Chrome or Chromium,
  Node 26, and npm.
