## Why

Some secrets still print in full when Claude Code shows command output: in XML when a comment or a description sits between a secret's name and its value, and in a few URL shapes (cameronsjo/cadence-hooks#2010).

## What Changes

- An XML name keeps pointing at its value across comments and `<description>` siblings, and plist's `<data>` counts as a value element.
- An apostrophe in an unquoted XML attribute no longer hides the rest of the tag.
- A URL signature is masked in a fragment, in a URL percent-encoded inside another URL, and right after a quote when it looks like a credential.
- Zapier and Mattermost incoming hook URLs are masked.

## Capabilities

### Modified Capabilities
- `secret-reads`: widens output masking for XML-shaped secrets, URL signatures and webhook URLs.

## Impact

`crates/cadence/src/redact_secret_output.rs`. The filter masks more, not less, with one exception: a tag with a stray quote before an attribute name (`<add key="password" "value="x">`) used to be read on past its end, and could mask a later value by accident. It now ends at its `>`.
