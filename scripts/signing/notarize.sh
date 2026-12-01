#!/bin/bash
# .zip・.dmg・.pkg を Apple の公証（notarization）に出し、結果を待ちます。
#
#   ./notarize.sh path/to/file.zip
#
#   NOTARY_KEY_ID          App Store Connect の API キーの ID（10 文字）
#   NOTARY_ISSUER_ID       App Store Connect の issuer ID（UUID）
#   NOTARY_KEY_P8_BASE64   AuthKey_<id>.p8 を base64 にしたもの
#
# Accepted 以外なら、Apple の記録を表示して失敗で終わります。
# staple は呼び出す側で行います（.zip ではなく .app や .dmg に）。
set -euo pipefail
file="${1:?usage: notarize.sh <file.zip|file.dmg|file.pkg>}"
: "${NOTARY_KEY_ID:?}" "${NOTARY_ISSUER_ID:?}" "${NOTARY_KEY_P8_BASE64:?}"

tmp="${RUNNER_TEMP:-$(mktemp -d)}"
key="$tmp/AuthKey_$NOTARY_KEY_ID.p8"
trap 'rm -f "$key"' EXIT
printf '%s' "$NOTARY_KEY_P8_BASE64" | base64 --decode > "$key"
auth=(--key "$key" --key-id "$NOTARY_KEY_ID" --issuer "$NOTARY_ISSUER_ID")

out="$(xcrun notarytool submit "$file" "${auth[@]}" --wait --timeout 1h --output-format json)" || true
echo "$out"
id="$(printf '%s' "$out" | plutil -extract id raw -o - - 2>/dev/null || true)"
status="$(printf '%s' "$out" | plutil -extract status raw -o - - 2>/dev/null || true)"
if [ "$status" != "Accepted" ]; then
  echo "::error::$(basename "$file") の公証の結果が '${status:-unknown}' でした" >&2
  [ -n "$id" ] && xcrun notarytool log "$id" "${auth[@]}" >&2 || true
  exit 1
fi
echo "公証できました: $file ($id)"
