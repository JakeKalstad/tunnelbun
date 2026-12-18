#!/usr/bin/env bash
# Preview by default. Apply only when explicitly requested, to an explicit owner/repo.
set -Eeuo pipefail
repo=${1:-}; mode=${2:---preview}
if [[ ! $repo =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || [[ $mode != --preview && $mode != --apply ]]; then
  echo "Usage: $0 OWNER/REPO [--preview|--apply]" >&2; exit 2
fi
description='Friendly self-hosted WireGuard VPN and private networking for your devices, people and AI agents. Includes guided setup, DNS filtering, access controls and REST/MCP automation. Built in Go.'
topics=(wireguard vpn self-hosted private-network mesh-network golang go networking homelab dns-filtering ad-blocking network-security ai-agents mcp oidc ldap webrtc kubernetes k3d automation)
# Replace topics deliberately as a single operation to avoid exceeding GitHub's 20-topic limit.
args=(); for topic in "${topics[@]}"; do args+=(-f "names[]=$topic"); done
printf 'Target: %s\nDescription: %s\nReplacement topics: %s\n' "$repo" "$description" "${topics[*]}"
if [[ $mode == --preview ]]; then echo 'Preview only: existing topic set would be replaced; no changes made.'; exit 0; fi
command -v gh >/dev/null || { echo 'Install and authenticate GitHub CLI first.' >&2; exit 1; }
gh repo view "$repo" --json nameWithOwner,description,repositoryTopics
printf 'Type the exact repository name (%s) to replace its description and topics: ' "$repo"; read -r confirmation
[[ $confirmation == "$repo" ]] || { echo 'Cancelled.'; exit 1; }
gh repo edit "$repo" --description "$description"
gh api --method PUT "repos/$repo/topics" "${args[@]}"
echo 'Review settings and upload assets/github/social-preview.png manually. Repository rename is not performed.'
