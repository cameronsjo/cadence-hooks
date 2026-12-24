---
section: Fixed
---

- **`redact-secret-output` masks more XML and URL secrets.** A secret's value in XML is now masked when a comment or a `<description>` sits between its name and its value, when it is in a property list's `<data>`, and when the tag holds an unquoted apostrophe. URL signatures are also masked after `#`, inside a redirect parameter, and in quotes, and so are Zapier and Mattermost hook URLs (#2010).
