#!/usr/bin/env bash
# Staged HTB Takeoff helper. Run from the Takeoff machine directory.
# No JWT rewriting, brute force, or automatic check-in submission is performed.
set -Eeuo pipefail

SCRIPT_PATH="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)/$(basename -- "${BASH_SOURCE[0]}")"
BASE_URL="${BASE_URL:-http://takeoff.htb}"
COOKIE_JAR="${COOKIE_JAR:-$PWD/cookies.txt}"
ORIGIN="${ORIGIN:-HTB}"
DESTINATION="${DESTINATION:-ATR}"
FLIGHT_DATE="${FLIGHT_DATE:-$(date -d tomorrow +%F 2>/dev/null || date +%F)}"
OUTPUT_BASE="${OUTPUT_BASE:-$(dirname -- "$SCRIPT_PATH")/output}"
OUT_DIR="${OUT_DIR:-}"
RUN_POINTER="${RUN_POINTER:-$(dirname -- "$SCRIPT_PATH")/.takeoff-last-run}"
if [[ -z "$OUT_DIR" ]]; then
  if [[ -s "$RUN_POINTER" ]]; then
    OUT_DIR="$(<"$RUN_POINTER")"
  else
    OUT_DIR="$OUTPUT_BASE/takeoff-run-$(date +%Y%m%d-%H%M%S)"
  fi
fi

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
need_cookie() { [[ -s "$COOKIE_JAR" ]] || die "cookie jar not found: $COOKIE_JAR (run from the Takeoff directory or set COOKIE_JAR)"; }
need_curl() { command -v curl >/dev/null || die 'curl is required'; }
confirm() {
  local phrase="$1" answer
  printf 'This changes state on %s. Type %s to continue: ' "$BASE_URL" "$phrase" >&2
  read -r answer
  [[ "$answer" == "$phrase" ]] || die 'confirmation did not match; stopped without sending the request'
}
request() {
  local method="$1" path="$2" body="$3" headers="$4"; shift 4
  curl --silent --show-error --max-time 20 --request "$method" \
    --cookie "$COOKIE_JAR" --dump-header "$headers" --output "$body" "$@" \
    "$BASE_URL$path" || die "request failed: $method $path"
}
prepare_output() {
  mkdir -p "$OUTPUT_BASE"
  printf '%s\n' "$OUT_DIR" > "$RUN_POINTER"
  mkdir -p "$OUT_DIR"
}

preflight() {
  need_cookie
  python3 - "$COOKIE_JAR" "$PWD/payload.txt" <<'PY'
import ast, base64, json, pathlib, re, sys, time
jar = pathlib.Path(sys.argv[1]).read_text(errors="replace")
m = re.search(r"session_token\s+(\S+)", jar)
if not m:
    raise SystemExit("ERROR: session_token not found in cookie jar")
parts = m.group(1).split(".")
if len(parts) != 3:
    raise SystemExit("ERROR: session_token is not a 3-part JWT")
def decode(part):
    part += "=" * (-len(part) % 4)
    return json.loads(base64.urlsafe_b64decode(part))
header, payload = decode(parts[0]), decode(parts[1])
if header.get("alg") != "HS256":
    raise SystemExit(f"ERROR: unexpected JWT algorithm: {header.get('alg')!r}")
print("cookie JWT: structurally valid; signature present (not cryptographically verified locally)")
print("header:", header)
print("payload user_id:", payload.get("user_id"), "issuer:", payload.get("iss"))
print("expires:", time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(payload.get("exp", 0))),
      "expired:", payload.get("exp", 0) <= time.time())
try:
    lines = pathlib.Path(sys.argv[2]).read_text().splitlines()
    p = next((ast.literal_eval(line[8:]) for line in lines if line.startswith("payload ")), None)
    if p and p.get("user_id") != payload.get("user_id"):
        print(f"NOTE: payload.txt user_id={p.get('user_id')} differs from cookie user_id={payload.get('user_id')}; ignoring payload.txt")
except (OSError, StopIteration, ValueError, json.JSONDecodeError):
    pass
PY
  printf 'Preflight is local only. Cookie jar was not modified.\n'
}

discover() {
  need_cookie; need_curl; prepare_output
  local query="/search/results?origin=$ORIGIN&destination=$DESTINATION&date=$FLIGHT_DATE&pax=1&class=Any"
  request GET "$query" "$OUT_DIR/results.html" "$OUT_DIR/results.headers"
  python3 - "$OUT_DIR/results.html" <<'PY'
import re, sys
from pathlib import Path
s = Path(sys.argv[1]).read_text(errors="replace")
ids = sorted(set(re.findall(r"/schedules/(\d+)", s)))
if not ids:
    raise SystemExit("No schedule IDs found. Check route/date, login state, and saved results.html.")
print("Schedule IDs:", " ".join(ids))
print("Saved current search response:", sys.argv[1])
PY
  printf 'Search: %s -> %s on %s (pax=1, class=Any)\n' "$ORIGIN" "$DESTINATION" "$FLIGHT_DATE"
}

seatmap() {
  need_cookie; need_curl; prepare_output
  local schedule="${1:-}"
  [[ "$schedule" =~ ^[0-9]+$ ]] || die 'usage: seatmap SCHEDULE_ID'
  request GET "/schedules/$schedule" "$OUT_DIR/schedule-$schedule.html" "$OUT_DIR/schedule-$schedule.headers"
  python3 - "$OUT_DIR/schedule-$schedule.html" <<'PY'
import sys
from html.parser import HTMLParser
from pathlib import Path
class Seats(HTMLParser):
    def __init__(self):
        super().__init__(); self.rows=[]; self.pending=None; self.in_label=False
    def handle_starttag(self, tag, attrs):
        attrs=dict(attrs)
        if tag == "input" and attrs.get("name") == "seat_ids":
            self.pending={"id":attrs.get("value", "?"), "disabled":"disabled" in attrs, "label":"?"}
            self.rows.append(self.pending)
        elif tag == "span" and self.pending is not None:
            self.in_label=True
    def handle_data(self, data):
        if self.in_label and self.pending is not None and data.strip():
            self.pending["label"]=data.strip(); self.pending=None; self.in_label=False
    def handle_endtag(self, tag):
        if tag == "span": self.in_label=False
p=Seats(); p.feed(Path(sys.argv[1]).read_text(errors="replace"))
if not p.rows:
    raise SystemExit("No seat_ids found; inspect schedule HTML before booking.")
print("Seat ID -> seat label (disabled rows are not selectable):")
for row in p.rows:
    print(f"{row['id']} -> {row['label']}" + (" [disabled]" if row["disabled"] else ""))
PY
}

book() {
  need_cookie; need_curl; prepare_output
  local schedule="${1:-}" seat="${2:-}" pnr card_id location
  [[ "$schedule" =~ ^[0-9]+$ && "$seat" =~ ^[0-9]+$ ]] || die 'usage: book SCHEDULE_ID SEAT_ID'
  local schedule_file="$OUT_DIR/schedule-$schedule.html"
  [[ -s "$schedule_file" ]] || seatmap "$schedule"
  python3 - "$schedule_file" "$seat" <<'PY'
import sys
from html.parser import HTMLParser
from pathlib import Path
class Seats(HTMLParser):
    def __init__(self):
        super().__init__(); self.values={}
    def handle_starttag(self, tag, attrs):
        attrs=dict(attrs)
        if tag == "input" and attrs.get("name") == "seat_ids":
            self.values[attrs.get("value", "")] = "disabled" not in attrs
p=Seats(); p.feed(Path(sys.argv[1]).read_text(errors="replace"))
if sys.argv[2] not in p.values:
    raise SystemExit("Seat ID is not present in this schedule's seat map")
if not p.values[sys.argv[2]]:
    raise SystemExit("Seat is disabled; select a currently available seat")
PY
  printf 'About to create a simulated CTF booking on %s using schedule %s, seat %s.\n' "$BASE_URL" "$schedule" "$seat"
  confirm BOOK
  request POST /book/start "$OUT_DIR/book-start.body" "$OUT_DIR/book-start.headers" \
    --header 'Content-Type: application/x-www-form-urlencoded' --data "schedule_id=$schedule&seat_ids=$seat"
  location="$(awk 'BEGIN{IGNORECASE=1} /^Location:/ {sub(/\r$/, ""); sub(/^[^:]*:[[:space:]]*/, ""); print; exit}' "$OUT_DIR/book-start.headers")"
  pnr="$(printf '%s' "$location" | sed -nE 's#^/book/([A-Za-z0-9]+)/passengers.*#\1#p')"
  [[ -n "$pnr" ]] || { sed -n '1,20p' "$OUT_DIR/book-start.headers"; die 'booking did not return /book/<PNR>/passengers'; }
  printf 'PNR: %s\n' "$pnr"

  request POST "/book/$pnr/passengers" "$OUT_DIR/passenger.body" "$OUT_DIR/passenger.headers" \
    --header 'Content-Type: application/x-www-form-urlencoded' \
    --data-urlencode 'full_name=CTF Test User' --data-urlencode 'dob=1990-01-01' \
    --data-urlencode 'id_type=passport' --data-urlencode 'id_number=P1234567'

  request POST /payment-cards "$OUT_DIR/card.body" "$OUT_DIR/card.headers" \
    --header 'Content-Type: application/x-www-form-urlencoded' \
    --data-urlencode 'pan=4242424242424242' --data-urlencode 'cardholder_name=CTF Test User' \
    --data-urlencode 'exp_month=12' --data-urlencode 'exp_year=2030'
  pay_booking "$pnr" "${PAYMENT_CARD_ID:-}"
  printf 'Booking/payment requests completed. PNR=%s\nResponse files: %s\n' "$pnr" "$OUT_DIR"
}

pay_booking() {
  local pnr="$1" card_id="${2:-}" ids
  [[ "$pnr" =~ ^[A-Za-z0-9]+$ ]] || die 'PNR must contain only letters and digits'
  request GET "/book/$pnr/payment" "$OUT_DIR/payment-form.html" "$OUT_DIR/payment-form.headers"
  ids="$(python3 - "$OUT_DIR/payment-form.html" <<'PY'
import re, sys
s = open(sys.argv[1], errors="replace").read()
ids = re.findall(r'<input[^>]+name=["\']payment_card_id["\'][^>]+value=["\'](\d+)', s, re.I)
if not ids:
 ids = re.findall(r'<input[^>]+value=["\'](\d+)["\'][^>]+name=["\']payment_card_id["\']', s, re.I)
print(" ".join(dict.fromkeys(ids)))
PY
  )"
  [[ -n "$ids" ]] || die "no payment_card_id options found; inspect $OUT_DIR/payment-form.html"
  if [[ -z "$card_id" ]]; then card_id="${ids%% *}"; fi
  [[ " $ids " == *" $card_id "* ]] || die "card ID $card_id is not offered for PNR $pnr (available: $ids)"
  printf 'Payment card ID: %s\n' "$card_id"
  confirm PAY
  request POST "/book/$pnr/payment" "$OUT_DIR/payment.body" "$OUT_DIR/payment.headers" \
    --header 'Content-Type: application/x-www-form-urlencoded' --data "payment_card_id=$card_id"
  printf 'Payment response saved; PNR=%s\n' "$pnr"
}

checkin() {
  need_cookie; need_curl; prepare_output
  request GET /check-in "$OUT_DIR/checkin.html" "$OUT_DIR/checkin.headers"
  python3 - "$OUT_DIR/checkin.html" "$OUT_DIR/qr_data.txt" "$OUT_DIR/qr.bin" <<'PY'
import base64, html, pathlib, re, sys
page = pathlib.Path(sys.argv[1]).read_text(errors="replace")
m = re.search(r'name=["\']qr_data["\']\s+value=["\']([^"\']+)', page, re.I)
if not m:
    if re.search(r'No upcoming trips to check in for', page, re.I):
        raise SystemExit("No upcoming booking on this account. Complete a booking first.")
    raise SystemExit("No qr_data field found; inspect checkin.html and account state.")
encoded = html.unescape(m.group(1))
raw = base64.b64decode(encoded, validate=True)
if len(raw) < 33:
    raise SystemExit("QR payload is too short to contain gob data plus HMAC-SHA256")
pathlib.Path(sys.argv[2]).write_text(encoded)
pathlib.Path(sys.argv[3]).write_bytes(raw)
print("QR extracted; bytes:", len(raw), "gob bytes:", len(raw)-32)
print("Gob type marker present:", b"gob.VerifyTicketAuthenticity" in raw[:96])
print("Saved locally:", sys.argv[2], "and", sys.argv[3])
print("The final 32 bytes are a signature; this helper does not forge or alter it.")
PY
}

submit_checkin() {
  need_cookie; need_curl; prepare_output
  local qr_file="$OUT_DIR/qr_data.txt"
  [[ -s "$qr_file" ]] || die "QR not found: run checkin first"
  confirm CHECK-IN
  request POST /api/check-in "$OUT_DIR/checkin-submit.body" "$OUT_DIR/checkin-submit.headers" \
    --header 'Content-Type: application/x-www-form-urlencoded' \
    --data-urlencode "qr_data@$qr_file" --data 'gate=WEB'
  printf 'Check-in response saved under %s. Review status/body; submission may trigger the application notification path.\n' "$OUT_DIR"
}

usage() {
  printf 'Usage (run from the Takeoff machine directory):\n'
  printf '  bash %s preflight\n  bash %s discover\n  bash %s seatmap SCHEDULE_ID\n  bash %s book SCHEDULE_ID SEAT_ID\n  bash %s pay PNR [CARD_ID]\n  bash %s checkin\n  bash %s submit-checkin\n\n' \
    "$SCRIPT_PATH" "$SCRIPT_PATH" "$SCRIPT_PATH" "$SCRIPT_PATH" "$SCRIPT_PATH" "$SCRIPT_PATH" "$SCRIPT_PATH"
  cat <<'EOF'
Optional environment: BASE_URL, COOKIE_JAR, ORIGIN, DESTINATION, FLIGHT_DATE, OUT_DIR, OUTPUT_BASE, PAYMENT_CARD_ID.
The script reuses a pointer next to itself so separate commands share one output directory under OUTPUT_BASE.
`book` and `submit-checkin` require interactive confirmation. Neither edits cookies.txt.
EOF
}

case "${1:-}" in
  preflight) preflight ;;
  discover) discover ;;
  seatmap) shift; seatmap "${1:-}" ;;
  book) shift; book "${1:-}" "${2:-}" ;;
  pay) shift; need_cookie; need_curl; prepare_output; pay_booking "${1:-}" "${2:-${PAYMENT_CARD_ID:-}}" ;;
  checkin) checkin ;;
  submit-checkin) submit_checkin ;;
  -h|--help|help|'') usage ;;
  *) usage >&2; die "unknown command: $1" ;;
esac