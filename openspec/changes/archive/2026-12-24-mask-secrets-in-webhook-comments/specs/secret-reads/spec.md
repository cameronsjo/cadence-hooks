## ADDED Requirements

### Requirement: A webhook setting's comment names no secret
`redact-secret-output` SHALL leave an unquoted plain webhook setting readable before a `#` comment only when the comment holds no `/`, `=` or `:`, no credential-shaped word and no strong secret name (`password`, `token`). A bare `pass` is an ordinary word there.

#### Scenario: Webhook setting comment that names a secret
- **WHEN** a Bash command prints `WEBHOOK=enabled # password <value>` or `webhook: enabled  # old secret, <value>`, where `<value>` is a short plain word
- **THEN** the hook masks from the webhook value to the end of the line, `<value>` included

#### Scenario: Webhook setting comment in ordinary words
- **WHEN** a Bash command prints `WEBHOOK=enabled # see the runbook`, `WEBHOOK=enabled # webhook for deploys`, `webhook: enabled # all tests pass` or `WEBHOOK=enabled # ask the auth team`
- **THEN** the hook leaves the output unchanged

## MODIFIED Requirements

### Requirement: Output masking covers webhook URLs
`redact-secret-output` SHALL mask the secret segment of a Slack (`hooks.slack.com` `/services/`, `/workflows/` or `/triggers/`, the last segment), Discord (`/api/webhooks/<id>/<secret>`) or Teams (`…/IncomingWebhook/`, the rest of the path) webhook URL, and the value of a name ending in `webhook`, `webhook_url` or `webhook_uri`. A name ending in `webhook` with no strong word before it SHALL leave only a lone plain setting word readable (`enabled`). Scheme, host and ids SHALL stay readable.

#### Scenario: Webhook URLs
- **WHEN** a Bash command prints `https://hooks.slack.com/services/T0001/B0002/<value>`, `https://hooks.slack.com/triggers/T0001/123456/<value>`, `https://discord.com/api/webhooks/123456789/<value>`, a Teams `…/IncomingWebhook/<value>` URL, `WEBHOOK_URL=https://example.com/hook/<value>`, `SLACK_WEBHOOK=https://example.com/x/<value>`, `webhook: [ "https://example.com/x/<value>" ]`, `webhook: Some("https://example.com/x/<value>")`, `SLACK_WEBHOOK=123456/<value>`, `AUTH_WEBHOOK=<value>`, or `SECRET_WEBHOOK=<value>`
- **THEN** the hook masks `<value>`

#### Scenario: Webhook metadata
- **WHEN** a Bash command prints `webhook_id: 12345`, `WEBHOOK_NAME=deploys`, `webhook: enabled`, or `webhook: cert-manager-webhook`
- **THEN** the hook leaves the output unchanged

#### Scenario: Plain webhook setting
- **WHEN** a Bash command prints `webhook: cert-manager-webhook`, `{"webhook": "enabled"}` or `webhook: enabled  # set by helm`
- **THEN** the hook leaves the output unchanged

#### Scenario: Id-shaped webhook setting masks, as on main
- **WHEN** a Bash command prints `webhook: v1alpha1` or `webhook: deploy2024` (a word with a letter-and-digit group of 8+ characters), or `webhook: enabled  # see charts/values.yaml` (a comment holding a `/`, `=` or `:`, or an id-shaped word)
- **THEN** the hook masks the value, as a strong name's value is masked

#### Scenario: Webhook value that is not a lone setting
- **WHEN** a Bash command prints `{"msg":"webhook: enabled, password: <value>"}`, `--set webhook=enabled,adminPassword=<value>`, `webhook: enabled;password: <value>`, `WEBHOOK=disabled # was https://example.com/h/<value>`, or a UUID `<value>`
- **THEN** the hook masks from the webhook value to the end of the field, `<value>` included
