# Quickstart: issue and spend your first token

This page takes you from a source checkout to a working Issuer and Origin on
your own machine in about five minutes, most of them spent compiling. You will
admit one user, issue them a token, spend it, and watch the second attempt to
spend it fail. You do not need to know anything about Privacy Pass.

It runs on Linux or macOS with a stable [Rust toolchain](https://rustup.rs) and
`curl`. Nothing here needs root, Docker, a domain name, or a certificate. When
you are done, the [server guide](deployment.md) puts the same pieces behind
nginx and HTTPS.

Two programs do the work. The **Issuer** gives tokens to users you have
admitted. The **Origin** checks a token in front of the thing you protect and
accepts each token only once. [Concepts](concepts.md) explains them in more
detail.

## 1. Build

From the root of the checkout:

```sh
cargo build --locked -p freebird-privacy-pass-service \
  --bin freebird-privacy-pass-service --example loopback_client
bin="$PWD/target/debug/freebird-privacy-pass-service"
client="$PWD/target/debug/examples/loopback_client"
```

## 2. Configure and initialize

One small file configures both programs. Everything that it does not mention
takes a safe default:

```sh
trial="$(mktemp -d)" && cd "$trial"
cat > freebird.conf <<'EOF'
issuer_name = "issuer.localhost"
origin_name = "origin.localhost"
issuer_state = "issuer"
origin_state = "origin"
EOF
"$bin" setup freebird.conf
```

`setup` creates the Issuer's signing key and gives the Origin the matching
public key. It prints the key's ID, a 64-character hexadecimal string, and some
next steps that apply to a server; ignore those for now.

## 3. Start both programs and check them

```sh
"$bin" serve-issuer --config freebird.conf 2> issuer.log &
"$bin" serve-origin --config freebird.conf 2> origin.log &
sleep 2
"$bin" doctor freebird.conf
```

`doctor` checks the configuration, the stored keys, and both running programs,
and confirms that the Origin trusts the key the Issuer signs with. Every line
should say `ok` or `info`, apart from a `warn` that no backup directory is set,
which matters only on a server. The end of its output looks like this:

```console
ok   origin (loopback): the Origin challenges with the Issuer's current key
info origin metrics: requests since start: accepted=0, no_token=1, malformed=0, replayed=0, expired=0, unknown_key=0, bad_signature=0, wrong_scope=0
summary: 10 ok, 1 warnings, 0 failures
```

`0 failures` means the deployment works.

## 4. Admit a user, issue a token, and spend it

Users must be *admitted* before they get tokens. An invitation is the simplest
kind of admission code: a one-use code that you hand to one user. The test
client then plays that user. It asks the Origin for a page and gets back a
*challenge*, a `401` reply that names the Issuer whose tokens the Origin
accepts. It spends the invitation at the Issuer for a token, spends the token
at the Origin (spending is also called *redemption*), and tries to spend the
same token again:

```sh
"$bin" provision-live issuer > invitation
"$client" http://127.0.0.1:8081 http://127.0.0.1:8082 < invitation
```

It prints:

```text
issuance: 200; redemption: 200; replay: 401; invitation retry: 403
```

The token worked once (`redemption: 200`), the second use was refused
(`replay: 401`), and the used invitation could not buy another token
(`invitation retry: 403`). The client never prints the invitation or the token.

## 5. See what the Origin saw

Each program counts what it did, without recording anything about who did it:

```sh
curl -s http://127.0.0.1:8082/freebird/metrics | grep '^freebird_origin_requests_total'
```

```text
freebird_origin_requests_total{outcome="accepted"} 1
freebird_origin_requests_total{outcome="bad_signature"} 0
freebird_origin_requests_total{outcome="expired"} 0
freebird_origin_requests_total{outcome="malformed"} 0
freebird_origin_requests_total{outcome="no_token"} 2
freebird_origin_requests_total{outcome="replayed"} 1
freebird_origin_requests_total{outcome="unknown_key"} 0
freebird_origin_requests_total{outcome="wrong_scope"} 0
```

One token was accepted and one replay was refused. `no_token` counts the
requests that arrived without a token and got a challenge, including the
one `doctor` made. [Troubleshooting](troubleshooting.md#why-are-tokens-refused)
explains each outcome.

## 6. Stop

```sh
kill %1 %2
```

Run the two `serve-` commands again to restart. The keys and the record of
spent tokens are kept in `issuer/` and `origin/`, so a spent token stays spent.
Delete the directory when you are finished: `rm -rf "$trial"`.

## Where to go next

| If you want to | Read |
| --- | --- |
| Run it on a server with HTTPS | [Deploy on a server](deployment.md) |
| Put a token check in front of a site you already run | [Protect a service](protect-a-service.md) |
| Let your application decide who gets tokens | [App admission](app-admission.md) and [integrating an application](integration.md) |
| Keep a deployment healthy | [Maintain a deployment](maintenance.md) |
| Find out why something fails | [Troubleshooting](troubleshooting.md) |

`scripts/test-quickstart.py` runs every command on this page and checks the
output shown here, so the page stays accurate.
