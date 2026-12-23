# boringfail-checker

Checker for [CVE-2026-114015](https://www.cve.org/CVERecord?id=CVE-2026-114015) (Apple BoringSSL / Security.framework certificate validation bypass).

> Fixed in iOS 27.3.1, iOS 18.7.13, iPadOS 27.3.1, iPadOS 26.7.5, iPadOS 18.7.13, iPadOS 17.7.12, macOS Golden Gate 27.3.1, macOS Tahoe 26.7.5, macOS Sequoia 15.8.5, macOS Sonoma 14.8.10, Safari 27.3.1, tvOS 27.3.1, visionOS 27.3.1, watchOS 27.3.1, watchOS 26.6.2, HomePod Software 27.3.1, and HomeView Software 27.3.1.

## How it works

`backend/` runs two TLS listeners that return HTTP `204`:

- **ok (`:8443`)**: serves your normal, publicly trusted certificate chain.
- **boringfail (`:8444`)**: prepends a self-signed EC P-256 certificate with corrupted `Validity` DER bytes (`backend/src/der.rs`) in front of the same chain.

`frontend/` reads `servers.json`, checks `:8443` for reachability, then probes `:8444`. Vulnerable Apple clients accept the malformed chain; patched and non-Apple clients reject it.

## Deployment

1. Obtain a publicly trusted certificate for the checker host (e.g. via certbot).
2. Start the backend:

   ```sh
   boringcheck-backend \
     --ok-listen 0.0.0.0:8443 \
     --boringfail-listen 0.0.0.0:8444 \
     --cert-chain /etc/letsencrypt/live/HOST/fullchain.pem \
     --cert-key /etc/letsencrypt/live/HOST/privkey.pem \
     --attacker-cn HOST
   ```

3. Open TCP ports `8443` and `8444`.
4. Point `frontend/servers.json` at `https://HOST:8443/` and `https://HOST:8444/`, and serve `frontend/` statically over HTTPS.

## Local development (macOS)

```sh
cd backend
cargo run -- --dev --verbose --out-dir .
```

This generates a dev CA (`dev-ca.pem`) and a leaf valid for `localhost` / `127.0.0.1` / `::1`. Trust the dev CA once (restart Safari afterwards):

```sh
security add-trusted-cert -d -r trustRoot -k "$HOME/Library/Keychains/login.keychain-db" dev-ca.pem
```

Test locally:

```sh
/usr/bin/nscurl https://127.0.0.1:8443/   # 204
/usr/bin/nscurl https://127.0.0.1:8444/   # 204 on vulnerable macOS, error on fixed
```

Remove the dev CA when done:

```sh
security delete-certificate -c "boringfail-checker dev CA"
```

Run tests:

```sh
cd backend && cargo test
```

## Note

The implementation is based on [mitmproxy PR #8731](https://github.com/mitmproxy/mitmproxy/pull/8731).

Parts of this project were developed with LLM assistance.

Made with ❤️ by 0x24a