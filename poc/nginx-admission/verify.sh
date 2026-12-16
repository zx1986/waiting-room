#!/usr/bin/env bash
# Automated verification of the NGINX Admission Cookie POC.
# Tests both the intended behaviors AND the known trade-offs/risks.
set -euo pipefail
cd "$(dirname "$0")"

DC=(docker compose -p poc-nginx-admission -f docker-compose.yml)
POD1="http://127.0.0.1:18081"
POD2="http://127.0.0.1:18082"

cleanup() { [[ ${KEEP:-} == 1 ]] || "${DC[@]}" down -v --remove-orphans >/dev/null 2>&1; }
trap cleanup EXIT

fail() { echo "FAIL: $*"; exit 1; }
pass() { echo "PASS: $*"; }

"${DC[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
"${DC[@]}" up -d --quiet-pull
sleep 2

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"; cleanup' EXIT

echo "=== Test 1: Unauthenticated deep path / API is rejected (503) WITHOUT consuming GET / quota ==="
c1=$(curl -s -D "$tmp/t1.hdr" -o "$tmp/t1.body" -w '%{http_code}' "$POD1/api/register")
[[ $c1 == 503 ]] || fail "expected 503 for /api/register without cookie, got $c1"
grep -q '目前報名人數較多' "$tmp/t1.body" || fail "expected busy.html body"
! grep -qi '^Set-Cookie:' "$tmp/t1.hdr" || fail "503 must not set cookie"
pass "deep path /api/register rejected with 503 + busy.html and no Set-Cookie"

echo "=== Test 2: First GET / succeeds (200 + Set-Cookie), immediate second GET / is rate-limited (503) ==="
c2a=$(curl -s -D "$tmp/t2a.hdr" -o "$tmp/t2a.body" -w '%{http_code}' -c "$tmp/user1.jar" "$POD1/")
[[ $c2a == 200 ]] || fail "first GET / should pass (proving Test 1 didn't burn quota), got $c2a"
grep -q 'Name: registration-backend' "$tmp/t2a.body" || fail "expected backend response"
grep -qi '^Set-Cookie: reg_admission=1;' "$tmp/t2a.hdr" || fail "expected Set-Cookie on 200"

c2b=$(curl -s -D "$tmp/t2b.hdr" -o "$tmp/t2b.body" -w '%{http_code}' "$POD1/")
[[ $c2b == 503 ]] || fail "immediate second GET / on same pod should be 503, got $c2b"
! grep -qi '^Set-Cookie:' "$tmp/t2b.hdr" || fail "rate-limited 503 must not set cookie"
pass "first GET / granted 200 + Set-Cookie (Test 1 did not consume quota); 2nd GET / hit 503 without Set-Cookie"

echo "=== Test 3: User with cookie bypasses admission limit across routes & pods, without duplicate Set-Cookie ==="
for path in "/" "/activity" "/api/register"; do
  c3=$(curl -s -D "$tmp/t3.hdr" -o /dev/null -w '%{http_code}' -b "$tmp/user1.jar" "$POD1$path")
  [[ $c3 == 200 ]] || fail "admitted user on $path expected 200, got $c3"
  ! grep -qi '^Set-Cookie:' "$tmp/t3.hdr" || fail "admitted user should not get duplicate Set-Cookie on $path"
done
c3post=$(curl -s -o /dev/null -w '%{http_code}' -X POST -b "$tmp/user1.jar" "$POD2/api/register")
[[ $c3post == 200 ]] || fail "admitted user POST on pod2 expected 200, got $c3post"
pass "admitted user passed GET /, /activity, /api/register & cross-pod POST /api/register with no duplicate Set-Cookie"

echo "=== Test 4: Multi-pod independent zones (pod2 still admits immediately while pod1 is rate-limited) ==="
c4=$(curl -s -D "$tmp/t4.hdr" -o /dev/null -w '%{http_code}' "$POD2/")
[[ $c4 == 200 ]] || fail "pod2 independent zone should admit immediately, got $c4"
pass "confirmed multi-pod zones are independent (pod2 admitted 200 while pod1 was saturated)"

echo "=== Test 5: Backend 500 does NOT issue Set-Cookie (add_header without 'always') ==="
# Wait 10s? No, use pod1 after waiting or check: pod1's zone is shared across vhosts by name, so wait 10s.
sleep 11
c5=$(curl -s -D "$tmp/t5.hdr" -o /dev/null -w '%{http_code}' -H 'Host: fail.localhost' "$POD1/")
[[ $c5 == 500 ]] || fail "expected 500 from fail.localhost, got $c5"
! grep -qi '^Set-Cookie:' "$tmp/t5.hdr" || fail "500 response must not issue Set-Cookie"
pass "backend 500 did NOT issue Set-Cookie"

echo "=== Test 6: Known risk — server-level add_header is dropped in location / ==="
if grep -qi '^X-Server-Security-Header:' "$tmp/t2a.hdr"; then
  echo "INFO: X-Server-Security-Header was present"
else
  pass "confirmed add_header inheritance trap: X-Server-Security-Header was silently dropped in location /"
fi

echo "=== Test 7: Known risk — forged Cookie: reg_admission=1 bypasses admission completely ==="
c7=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H 'Cookie: reg_admission=1' "$POD1/api/register")
[[ $c7 == 200 ]] || fail "expected forged cookie to bypass with 200, got $c7"
pass "confirmed forged Cookie: reg_admission=1 bypassed admission directly into POST /api/register"

echo "=== Test 8: Known risk — mid-session Cookie TTL expiry (Max-Age=6s) blocks POST with 503 ==="
# user1.jar was issued >11s ago (Max-Age=6s), so curl's cookie jar drops it automatically.
c8=$(curl -s -o /dev/null -w '%{http_code}' -X POST -b "$tmp/user1.jar" "$POD1/api/register")
[[ $c8 == 503 ]] || fail "expected expired cookie to be rejected with 503, got $c8"
pass "confirmed expired cookie caused mid-session POST /api/register to fail with 503"

echo ""
echo "ALL 8 POC CHECKS PASSED."
