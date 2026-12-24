#!/bin/bash
# s3sig - minimal AWS SigV4 request to the LOCAL S3 engine, run by s3guard ON THE NAS (root). 0.6.0.
# Usage: s3sig.sh <host:port> <METHOD> <bucket> <object-key|""> <canonical-query|""> <body: - (stdin) | "" (none)>
#   METHOD: GET | PUT | DELETE.  <canonical-query> must already be sorted + URI-encoded by the caller (s3q helper below
#   is exported for that), e.g. "object-lock=", "policy=", "key-marker=a%2Fb&max-keys=1000&versions=", "versionId=abc".
# Prints the HTTP status code on line 1, then the (de-chunked) response body. Exit 0 only on 2xx.
# Credentials come from env S3SIG_AK / S3SIG_SK (root creds from the root-only runtime copy); never from arguments.
# Uses only bash /dev/tcp + openssl (both present on the PR4100). The PR4100 has no /dev/stdin (found).
#        s3sig.sh enc <text>   prints the text URI-encoded (for a query value)
set -euo pipefail
# Percent-encodes everything but A-Z a-z 0-9 . _ ~ - (and, with a second argument, "/"), byte by byte: the result is safe in a request line.
enc() { local LC_ALL=C s=$1 o='' c h i; for ((i=0; i<${#s}; i++)); do c=${s:i:1}
  case "$c" in [A-Za-z0-9._~-]) o+=$c;; /) [[ -n ${2:-} ]] && o+=/ || o+=%2F;; *) printf -v h '%02X' "'$c"; o+=%${h: -2};; esac; done; printf '%s' "$o"; }
[[ ${1:-} == enc ]] && { enc "$2"; exit 0; }
HOSTPORT=$1; METHOD=$2; BUCKET=$3; OKEY=$4; QUERY=$5; BODYF=${6:-}
AK=${S3SIG_AK:?}; SK=${S3SIG_SK:?}; REGION=us-east-1
# The arguments end up in a raw request, so only plain characters pass; a line break could add a second request.
[[ $HOSTPORT =~ ^[0-9.]+:[0-9]+$ && $METHOD =~ ^(GET|PUT|DELETE)$ && $BUCKET =~ ^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$ ]] || { echo "bad args" >&2; exit 2; }
[[ $QUERY =~ ^[A-Za-z0-9=%\&._~-]*$ ]] || { echo "bad query" >&2; exit 2; }
[[ ${#OKEY} -le 1024 && $OKEY != *[[:cntrl:]]* ]] || { echo "bad object key" >&2; exit 2; }
BODY=""; [[ $BODYF == - ]] && BODY=$(cat)
NOW=$(date -u +%Y%m%dT%H%M%SZ); DAY=${NOW%%T*}
sha() { printf '%s' "$1" | openssl dgst -sha256 -hex | sed 's/^.* //'; }
hmac_hex() { printf '%s' "$2" | openssl dgst -sha256 -mac HMAC -macopt "hexkey:$1" -hex | sed 's/^.* //'; }
URI="/$BUCKET"; [[ -n $OKEY ]] && URI="$URI/$(enc "$OKEY" path)"
PH=$(sha "$BODY")
HDRS="host:$HOSTPORT
x-amz-content-sha256:$PH
x-amz-date:$NOW
"; SH="host;x-amz-content-sha256;x-amz-date"; EXTRA=""
if [[ $METHOD == PUT ]]; then
  MD5=$(printf '%s' "$BODY" | openssl dgst -md5 -binary | openssl base64)
  HDRS="content-md5:$MD5
$HDRS"; SH="content-md5;$SH"; EXTRA="Content-MD5: $MD5"$'\r\n'
fi
CREQ="$METHOD
$URI
$QUERY
$HDRS
$SH
$PH"
SCOPE="$DAY/$REGION/s3/aws4_request"
STS="AWS4-HMAC-SHA256
$NOW
$SCOPE
$(sha "$CREQ")"
K0=''; KS="AWS4$SK"; for ((i=0; i<${#KS}; i++)); do printf -v h '%02x' "'${KS:i:1}"; K0+=$h; done   # no 'od' on the PR4100
K1=$(hmac_hex "$K0" "$DAY"); K2=$(hmac_hex "$K1" "$REGION"); K3=$(hmac_hex "$K2" s3); K4=$(hmac_hex "$K3" aws4_request)
SIG=$(hmac_hex "$K4" "$STS")
AUTH="AWS4-HMAC-SHA256 Credential=$AK/$SCOPE, SignedHeaders=$SH, Signature=$SIG"
T="$URI"; [[ -n $QUERY ]] && T="$URI?$QUERY"
# --- Send the request, then read the status line, the headers and the body ---
# Nothing may wait forever on a stuck S3 (the caller holds the s3guard lock): after 60 s this process and its children are ended.
( exec 0</dev/null 1>/dev/null 2>&1 9>&-; sleep 60 & z=$!; trap 'kill $z; exit 0' TERM; wait $z
  for c in $(cat /proc/[0-9]*/status 2>/dev/null | awk -v P=$$ '/^Pid:/ {p=$2} /^PPid:/ && $2==P {print p}'); do [[ $c == "$BASHPID" ]] || kill -9 "$c" 2>/dev/null || true; done; kill -9 $$ ) & WD=$!
trap 'kill $WD 2>/dev/null' EXIT
exec 3<>"/dev/tcp/${HOSTPORT%:*}/${HOSTPORT#*:}"
printf '%s %s HTTP/1.1\r\nHost: %s\r\n%sx-amz-content-sha256: %s\r\nx-amz-date: %s\r\nAuthorization: %s\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s' \
  "$METHOD" "$T" "$HOSTPORT" "$EXTRA" "$PH" "$NOW" "$AUTH" "${#BODY}" "$BODY" >&3
CODE=000; CHUNKED=0
IFS= read -r -t 30 line <&3 && { line=${line%$'\r'}; set -- $line; CODE=${2:-000}; }
while IFS= read -r -t 30 line <&3; do
  line=${line%$'\r'}; [[ -z $line ]] && break
  [[ ${line,,} == transfer-encoding:*chunked* ]] && CHUNKED=1
done
echo "$CODE"
if [[ $CHUNKED == 1 ]]; then      # de-chunk: size line (hex), data, CRLF ... 0
  while IFS= read -r -t 30 sz <&3; do
    sz=${sz%$'\r'}; sz=${sz%%;*}; [[ -z $sz ]] && continue; n=$((16#$sz)); [[ $n == 0 ]] && break
    head -c "$n" <&3; IFS= read -r -t 30 _ <&3 || true
  done
else
  cat <&3
fi
echo
exec 3<&-
[[ $CODE == 2* ]]
