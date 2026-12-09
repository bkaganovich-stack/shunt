# Interface copy

The rule for new screens, API messages and diagnostic reports: **fact → impact → action**. Leave out the parts that are not needed.

- A fact is backed by an API response or a measurement. With nothing observed, show "No data".
- A changed DHCP server does not establish the cause of an event. Draw no conclusions about payment, an outage or all connections dropping without measurements.
- Mark a possible consequence explicitly: "External connections may drop".
- No talking in the author's voice, no rhetorical questions, no arguing with an imagined reader, and no filler such as "actually".
- An action leads to a specific place. The section name comes from the navigation registry; a warning needs a clickable link with the full path.
- "Global rules" are exceptions applied before profiles (except the emergency "All direct"). "Profile rules" are the rules inside the selected profile. Resetting a profile does not delete the global rules.
- "Modified" means the saved settings differ from the defaults or from the original copy. An unsaved draft is a separate state.
- The interface's source strings are Russian, and every new one gets an English translation in `static/locales/en.json`; dynamic text gets a translation template.

When checking the interface, review both the static labels and the messages the API returns. Check the meaning, the source of each fact, the path to the action, both themes, and both languages (Russian and English).
