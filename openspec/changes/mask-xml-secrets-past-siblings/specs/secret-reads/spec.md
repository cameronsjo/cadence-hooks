## ADDED Requirements

### Requirement: Output masking steps over text between an XML name and its value
When `redact-secret-output` follows a secret-named attribute, `<name>` or `<key>` to a value element, it SHALL step over comments and `<description>` siblings, whatever they hold, on the way, and SHALL also accept a `<data>` element as the value. A secret inside the comment or description SHALL still be masked. Any other text or element between them MUST end the search. A quote in a tag SHALL open an attribute value only right after an `=`.

#### Scenario: Comment, description or data
- **WHEN** a Bash command prints `<setting name="ApiKey"><!-- c --><value>V</value></setting>`, `<name>db.password</name><description>d</description><value>V</value>`, or `<key>password</key><data>V</data>`
- **THEN** the hook masks `V`

#### Scenario: Secret inside the comment
- **WHEN** a Bash command prints `<setting name="ApiKey"><!-- <value>V</value> --><value>W</value></setting>`
- **THEN** the hook masks `V` and `W`

#### Scenario: Apostrophe in an unquoted attribute
- **WHEN** a Bash command prints `<password hint=it's>V</password>`
- **THEN** the hook masks `V`

#### Scenario: Other content in between
- **WHEN** a Bash command prints `<name>db.password</name><!-- c --> note <value>App</value>`
- **THEN** the hook leaves the output unchanged

### Requirement: Output masking covers signatures in fragments, redirects and quotes
`redact-secret-output` SHALL also mask a URL signature parameter after a `#` with no blank or `#` before it, and one inside a URL percent-encoded once in another URL (`%3F`, `%26` or `%23` before the name, `%3D` after it), up to the first escape other than `%25`, `%2B`, `%2F`, `%3D` or `%7E`. A value right after a quote SHALL be masked only when it is base64 or percent-encoded text that looks like a credential, so source code that adds a variable there stays readable.

#### Scenario: Fragment and redirect parameter
- **WHEN** a Bash command prints `https://x.example/share#sig=<value>` or `/l?to=https%3A%2F%2Fa.example%2Fc%3Fsv%3D1%26sig%3D<value>%26se%3D2`
- **THEN** the hook masks `<value>` and keeps the rest of the URL

#### Scenario: Quoted value
- **WHEN** a Bash command prints `https://x.example/c?sig="<value>"`
- **THEN** the hook masks `<value>`

#### Scenario: Source code and flags
- **WHEN** a Bash command prints `"?sig=" + sign(path)`, `docs#signature`, or `%3Fsignature%3Dtrue`
- **THEN** the hook leaves the output unchanged

### Requirement: Output masking covers Zapier and Mattermost hook URLs
`redact-secret-output` SHALL mask the segment after the account id in `hooks.zapier.com/hooks/catch/<id>/` and `/hooks/standard/<id>/`, and the 26-character lowercase id, holding at least one digit, in an `http` or `https` URL holding `/hooks/<id>`.

#### Scenario: Zapier and Mattermost
- **WHEN** a Bash command prints `https://hooks.zapier.com/hooks/catch/123456/<value>/` or `https://chat.example.com/hooks/<26-character id>`
- **THEN** the hook masks the secret segment and keeps the rest of the URL

#### Scenario: Other hook paths
- **WHEN** a Bash command prints `https://api.github.com/repos/o/r/hooks/12345678` or a docs page `https://example.com/hooks/<26 letters>`
- **THEN** the hook leaves the output unchanged
