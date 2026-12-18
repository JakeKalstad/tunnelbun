# Rebrand acceptance checklist

- [ ] Inventory public-facing names, compatibility-sensitive identifiers and old-name references.
- [ ] New name, wordmark, favicon, page titles and Bun are coherent across existing pages.
- [ ] Existing paths, service names, API clients, env vars, CA, issuer, enrolments and state remain compatible; migration and rollback reviewed.
- [ ] Shared components and CSS tokens; no unnecessary external modules, remote fonts, scripts or analytics.
- [ ] Light/dark, 320/375/768/1280px layouts, accessible names, focus, 200% zoom, contrast, keyboard and reduced motion reviewed.
- [ ] Network scope, access roles, readiness, errors, recency and destructive confirmations remain accurate.
- [ ] Non-JS pages operate without JavaScript; WebRTC behavior preserved.
- [ ] User/admin/unauthenticated/denied routes tested; escaping and CSRF preserved.
- [ ] Legacy upgrade fixture tested without certificate regeneration or state reset.
- [ ] DNS, device export, gateway, messages, agents, MCP, Kubernetes and relay workflows reviewed against actual functionality.
- [ ] README and quickstart preserve important safety limitations; release status reflects current evidence.
- [ ] GitHub description, topics, banner and social image reviewed; external publication requires explicit approval.
- [ ] Name/trademark/domain/namespace clearance and licence reviewed before publishing.
- [ ] Build, vet, tests and browser smoke tests recorded; unavailable physical/network integration gates flagged, not treated as passed.
