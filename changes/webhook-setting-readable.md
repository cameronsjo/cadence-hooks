---
section: Fixed
---

- **`redact-secret-output` leaves a bare `webhook` setting readable, and reads XML held in a CDATA body.** A name whose last segment is `webhook` (`webhook:`, `SLACK_WEBHOOK=`) now leaves its value readable when that value is one plain setting word that ends the field on its own (letters, digits, `_`, `.`, `-`, not credential- or id-shaped, followed by nothing or a `#` comment with no `/`, `=` or `:`, no credential-shaped word and no secret-named word), so `webhook: enabled` and `webhook: cert-manager-webhook` pass through. Any other value, a strong word before `webhook` (`SECRET_WEBHOOK`) and a `*WEBHOOK_URL` name mask to the end of the field as before. XML inside an unmasked CDATA body (`<config><![CDATA[<password>V</password>]]></config>`, a NuGet `ClearTextPassword` in a JUnit `<system-out>`) is now scanned by the same rules. The secret-reads spec also names the `<string>` child a secret-named attribute masks. (#1846)
