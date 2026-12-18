# Tunnelbun brand guide

## Strategy

Tunnelbun is a friendly, self-hosted private networking platform built around WireGuard. It connects a user's own devices and authorised people, provides optional gateway LAN access and DNS filtering, supports browser-based private-network communications, and exposes restricted AI-agent and infrastructure workflows. The first experience should be understandable without networking knowledge, while preserving advanced controls.

- Public name: **Tunnelbun** (capital T in prose; lowercase wordmark).
- Mascot: **Bun**, an approachable terracotta rabbit with a small connectivity mark on its belly.
- Main tagline: **One private mesh for your compute, storage, comms, and AI.**
- Functional descriptor: **Self-hosted private networking, powered by WireGuard.**
- Short CTA: **Connect a device**. First-run CTA: **Create your first network**.
- Voice: clear, warm, concise, adult; use normal words first, then explain the technical term.
- Avoid promising anonymity, absolute security, automatic remote access, universal ad blocking or full-internet VPN routing.
- Do not call the project open source until the actual repository licence has been checked.

## Visual system

| Token | Light value | Role |
|---|---|---|
| Cream | #F7EEDF | Canvas, onboarding illustrations |
| Paper | #FFFDF8 | Cards and form surfaces |
| Terracotta | #D88D66 | Mascot, decorative accent only |
| Sage | #547B60 | Secondary visual accent |
| Pine | #365B43 | Primary buttons and links |
| Cocoa | #704C38 | Wordmark, warm headings |
| Forest ink | #293B32 | Primary text |
| Muted | #605D52 | Supporting text |
| Border | #D8CBB9 | Decorative separators |
| Strong border | #8B7D69 | Interactive boundaries |

Use pine, not terracotta, for small-text primary buttons. Status colours are separate from branding. Status must always include text and, where appropriate, an icon. The dark theme uses deep forest surfaces, ivory text and pale sage action colours; see tokens. Verify WCAG 2.2 AA contrast on the actual rendered combinations, including focus, hover, disabled states and control boundaries.

Typography: Nunito (headings) and Inter (body) are the preferred web fonts. System rounded/system sans fallbacks are supplied; default to local fonts or system fonts, never remote font calls on private installations. Wordmark artwork uses Lato and fallback. Body 16px, small 14px, heading scale 20/24/32/40px, line height 1.5. Use 4px spacing increments, 12px controls, 16px cards, 24px illustration panels. Minimum touch target 44×44px where practical. Avoid excess whitespace in advanced tables.

## Logo and imagery

Use the transparent light wordmark on cream/paper; dark wordmark on dark forest. Use app-icon.svg in square brand contexts. Clear space: at least one quarter of the mark height. Minimum icon size 24px for detailed mark; supplied favicon variants cover 16/32/48px. Do not stretch, rotate or recolour Bun. Do not put mascots in destructive confirmation dialogs or pretend mascot expressions indicate verified connectivity. SVG is the canonical source; PNG is for platforms requiring raster. Use decorative alt="" on redundant images; provide descriptive alt for informative standalone illustrations.

| Pose | Appropriate use |
|---|---|
| hello | Welcome, sign-in, first network |
| connected | Completed connection check, only when verified |
| thinking | Pending checks, optional setup help |
| resting | Empty state, intentionally inactive capability |
| protecting | DNS filtering setup (not a proof of protection) |
| agent | Private AI process setup |

## Vocabulary

| Technical label | Preferred user-facing label | Guardrail |
|---|---|---|
| Network | Private network | “Burrow” optional marketing metaphor, never ambiguous access scope |
| Gateway | Home hub (gateway) | Advanced settings retain gateway |
| Peer enrolment | Connect a device | Preserve approve/deny semantics |
| Handshake | Connection check | Show timestamp; local readiness is not a remote handshake |
| DNS filtering | Browsing protection (DNS filtering) | Explain bypass and ad-blocking limits |
| ACL | Access rules | Show exact permissions and scope |
| OIDC/LDAP | Sign-in and accounts | Retain protocol names in admin settings |
| Agent VPN | Private AI assistant | Distinguish network isolation from API permissions |
| Kubernetes | Kubernetes workspaces | Keep cluster and namespace terminology accurate |
| MCP/REST | Automation tools (MCP/API) | Never imply broad access by default |

## UX

Navigation: Home, Devices, Networks, People & access, Browsing protection, Messages & calls, AI assistants, Advanced. Under Advanced keep Gateway capabilities, Automation/API, Kubernetes, Relay, Diagnostics and documentation discoverable. Roles determine visibility; server-side authorization remains authoritative. Default network selection is explicit, remembered only according to existing safe semantics. Use a step-by-step setup rather than displaying every configuration field at once. Show relevant technical detail on demand using native details/summary. The primary user path is network → access (optional when appropriate) → hub → devices → verify.

States: distinguish not configured, disabled by choice, pending, locally ready, verified, degraded, stale, unknown and failed. Never imply successful setup from missing telemetry. Display recency and the affected network. Use exact diagnostic messages in an expandable technical section. Troubleshooting: tell people what happened, why if known, and the next safe action. No forced re-enrolment to fix a connection.

Dark and light themes should both support keyboard navigation, visible focus, reduced motion, narrow mobile screens and screen-reader accessible controls. Avoid animations in forms, remote telemetry, CDN assets or frontend dependencies merely for branding.
