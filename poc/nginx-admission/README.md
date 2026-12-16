# NGINX Open Source Admission Cookie POC

Local Docker Compose POC for [`registration_nginx_admission_guide.html`](registration_nginx_admission_guide.html): 2 independent `nginx:1.29-alpine` pods (`:18081`, `:18082`) in front of a fake backend (`traefik/whoami`), with no Redis and no application code changes.

## Run automated verification

```sh
./poc/nginx-admission/verify.sh
# Keep containers running afterwards for manual browser testing:
KEEP=1 ./poc/nginx-admission/verify.sh
```

## What `verify.sh` verifies

1. Unauthenticated deep paths (`/api/register`) return `503` + `busy.html` **without** consuming the `GET /` `limit_req` quota (`rewrite` phase runs before `preaccess`).
2. First `GET /` returns `200` + `Set-Cookie: reg_admission=1`; immediate second `GET /` on the same pod returns `503` without `Set-Cookie`.
3. Admitted users pass `/`, `/activity`, `/api/register`, and cross-pod `POST /api/register` with `200` and no duplicate `Set-Cookie`.
4. **Multi-pod independent zones**: `pod2` admits immediately while `pod1` is saturated.
5. **Backend 500**: `add_header` without `always` does not issue `Set-Cookie` on 500 responses.
6. **Known risk (`add_header` inheritance)**: server-level headers (`X-Server-Security-Header`) are silently dropped in `location /` because `location /` declares `add_header Set-Cookie`.
7. **Known risk (cookie forgery)**: any client sending `Cookie: reg_admission=1` directly bypasses `GET /` admission and reaches `POST /api/register`.
8. **Known risk (fixed TTL expiry)**: once `Max-Age` elapses (6s in POC, 600s in guide), an active user's `POST /api/register` fails with `503`.
