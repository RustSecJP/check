#!/bin/bash
# CI の secrets から、Developer ID Application の証明書を一時的なキーチェーンに取り込みます。
#
#   MACOS_CERT_P12_BASE64  .p12（証明書と秘密鍵）を base64 にしたもの
#   MACOS_CERT_PASSWORD    .p12 を書き出したときのパスワード
#   KEYCHAIN_PASSWORD      一時的なキーチェーンのパスワード（でたらめな文字列でよい）
#
# 署名に使う ID（SHA-1）を表示し、GitHub Actions では後の手順に SIGN_IDENTITY として渡します。
# キーチェーンは $RUNNER_TEMP に置くので、ジョブが終わると runner ごと消えます。
set -euo pipefail
: "${MACOS_CERT_P12_BASE64:?}" "${MACOS_CERT_PASSWORD:?}" "${KEYCHAIN_PASSWORD:?}"

tmp="${RUNNER_TEMP:-$(mktemp -d)}"
keychain="$tmp/signing.keychain-db"
p12="$tmp/cert.p12"
trap 'rm -f "$p12"' EXIT

printf '%s' "$MACOS_CERT_P12_BASE64" | base64 --decode > "$p12"
security create-keychain -p "$KEYCHAIN_PASSWORD" "$keychain"
security set-keychain-settings -lut 21600 "$keychain"
security unlock-keychain -p "$KEYCHAIN_PASSWORD" "$keychain"
security import "$p12" -k "$keychain" -P "$MACOS_CERT_PASSWORD" -T /usr/bin/codesign -T /usr/bin/security
security set-key-partition-list -S apple-tool:,apple:,codesign: -s -k "$KEYCHAIN_PASSWORD" "$keychain" > /dev/null
# codesign が見つけられるよう、検索の先頭に置きます
security list-keychains -d user -s "$keychain" $(security list-keychains -d user | tr -d '"')

identity="$(security find-identity -v -p codesigning "$keychain" | awk '/Developer ID Application/ { print $2; exit }')"
if [ -z "$identity" ]; then
  echo "::error::.p12 に 'Developer ID Application' の ID がありません" >&2
  security find-identity -v -p codesigning "$keychain" >&2
  exit 1
fi
security find-identity -v -p codesigning "$keychain" | grep "$identity"
if [ -n "${GITHUB_ENV:-}" ]; then
  echo "SIGN_IDENTITY=$identity" >> "$GITHUB_ENV"
  echo "SIGN_KEYCHAIN=$keychain" >> "$GITHUB_ENV"
fi
echo "$identity"
