# GitHub repository metadata & discoverability

## Recommended settings

**Repository name:** `tunnelbun` (verify owner namespace and name availability first).

**About description (primary):**

> Friendly self-hosted WireGuard VPN and private networking for your devices, people and AI agents. Includes guided setup, DNS filtering, access controls and REST/MCP automation. Built in Go.

**Alternative shorter description:**

> Your own private network, made friendly. Self-hosted WireGuard VPN, DNS filtering and isolated AI agents, built in Go.

**Website:** Set only to a real, verified project documentation or landing-page URL; no placeholder domain is assumed.

**Topics (20, no speculative features):**

`wireguard` `vpn` `self-hosted` `private-network` `mesh-network` `golang` `go` `networking` `homelab` `dns-filtering` `ad-blocking` `network-security` `ai-agents` `mcp` `oidc` `ldap` `webrtc` `kubernetes` `k3d` `automation`

**Social preview:** `assets/github/social-preview.png` (1280×640, solid background, under 1 MB). Upload in GitHub → repository Settings → Social preview. Use the README banner separately. The social preview setting is not an arbitrary README image; it requires explicit upload.

## Search intent

Use natural text in README headings, docs pages, release notes and repo description rather than repeating keyword lists. Suggested high-intent phrases: self-hosted WireGuard controller; private network for home lab; WireGuard DNS filtering; VPN for AI agents; isolated Linux AI agents; WireGuard MCP server; Go WireGuard management; self-hosted private network dashboard; WireGuard Android setup; private Kubernetes API access. These are proposed relevant keywords, not measured search-volume or ranking guarantees.

Suggested doc pages/titles (map to existing pages instead of duplicating content):
- Getting started with a self-hosted WireGuard VPN
- Connect Android and desktop devices to your private network
- Set up DNS filtering on your WireGuard network
- Run an isolated Linux AI assistant with WireGuard
- Automate private networks with MCP and REST
- Access a k3d Kubernetes API over a private network
- Configure OIDC, LDAP and access rules
- Troubleshoot WireGuard handshakes and gateway readiness

## Website metadata (only if public website exists)

Title: `Tunnelbun — Self-hosted WireGuard VPN & Private Networking`
Description: `Connect your devices, people and AI agents on a private network you host yourself. Guided WireGuard setup, DNS filtering and automation, built in Go.`
Open Graph title: `Tunnelbun — Your world, connected`
Open Graph description: same as description. Use the social image with an absolute verified public URL on the marketing site; never expose a private dashboard or embed private hostnames. Add canonical URL only after verifying production domain. Private dashboard pages must not be indexed; do not confuse robots directives with authorization. Avoid external analytics in the private UI.

## Launch and migration

Use “Tunnelbun (formerly Meshgate)” in README and a release note for the transition. Preserve links and document redirects where supported; do not assume a GitHub repo rename fixes package imports, image names, automation endpoints or OIDC origins. Review downstream clones, workflows, submodules, links, package registry identifiers and automation before changing names. Do not invent licence badges, build badges, version status, security seals or stars. Use real workflow identifiers and actual repository owner if adding badges. Verify licence and release status before public launch.

GitHub references: https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/classifying-your-repository-with-topics ; https://docs.github.com/en/repositories/managing-your-repositorys-settings-and-features/customizing-your-repository/customizing-your-repositorys-social-media-preview
