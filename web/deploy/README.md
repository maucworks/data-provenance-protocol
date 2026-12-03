# mauc.nl mirror for the web demo

GitHub Pages stays the canonical host named in the grant. This is the
header-capable mirror: same `web/dist/` build, real HTTP headers
(Pages can only send the CSP as a meta tag).

## Build and publish (CI)

`.github/workflows/ci.yml` builds the image from `web/dist/` on every
push to `main` and pushes `ghcr.io/maucworks/dpp-web:latest` plus the
short commit hash. Base images are pinned by digest in `Dockerfile`.
After the first push, set the `dpp-web` package to public and link it
to the repository (author action, one-off).

## Serve (author-owned server, nginx proxy manager)

1. Pull: `docker pull ghcr.io/maucworks/dpp-web:latest`.
2. Run behind the proxy (example):
   `docker run -d --name dpp-web --restart unless-stopped -p 127.0.0.1:8090:80 ghcr.io/maucworks/dpp-web:latest`.
3. In nginx proxy manager add a proxy host for the domain:
   forward to `127.0.0.1:8090`, enable "Block Common Exploits", TLS
   via Let's Encrypt, force TLS, HTTP/2. HSTS comes from the proxy's
   TLS settings; the image itself only serves port 80.
4. Check: `curl -sSI https://<domain>/` shows the headers from
   `nginx.conf`; run the URL through internet.nl and record the
   result in `web/README.md`.

## CSP note

The policy equals the meta tag in `index.html` plus
`frame-ancestors 'none'` (unsettable from a meta tag). Any script,
style or image change to the page must update both places; CI does
not check this yet (open: add a header/meta consistency test).
