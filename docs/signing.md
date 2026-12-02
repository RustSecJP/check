# macOS のバイナリの署名と公証

macOS 向けの `rustsecjp-check` は、下の Actions の secrets が入るまで署名しません（今までどおり）。
secrets を入れると、リリースのワークフローが Developer ID で署名し（`codesign --options runtime --timestamp`）、
zip にして Apple の公証（`xcrun notarytool submit --wait`）に出します。Linux と Windows は変わりません。

| Secret | 中身 |
| --- | --- |
| `MACOS_CERT_P12_BASE64` | *Developer ID Application* の証明書と秘密鍵（.p12）を base64 にしたもの |
| `MACOS_CERT_PASSWORD` | .p12 のパスワード |
| `KEYCHAIN_PASSWORD` | runner の一時的なキーチェーンのパスワード（でたらめな文字列でよい） |
| `NOTARY_KEY_ID` / `NOTARY_ISSUER_ID` | App Store Connect の API キーの ID と issuer ID |
| `NOTARY_KEY_P8_BASE64` | `AuthKey_<id>.p8` を base64 にしたもの |

単体のバイナリには公証の記録を貼り付け（staple）できないので、Gatekeeper はネットで記録を確かめます。
落としたバイナリは次のように確かめられます。

```sh
codesign -dv --verbose=2 rustsecjp-check   # Authority=Developer ID Application: …、flags=0x10000(runtime)
spctl -a -vv -t install rustsecjp-check    # source=Notarized Developer ID
```
