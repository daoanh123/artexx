#!/usr/bin/env bash
# Fetch or update the offline knowledge base that worker agents grep before
# guessing payloads (idea from Cairn's worker container).
#
# Usage: scripts/fetch-knowledge.sh [target-dir] [collection ...]
#   target-dir  defaults to $SCOPEWEAVER_KNOWLEDGE_DIR, else ./knowledge
#               (run it from the folder that holds the scopeweaver binary so the
#               default matches the server's BaseDir()/knowledge).
#   collection  optional subset of the names below; default = all.
#
# Re-running updates existing checkouts (git pull --ff-only). Only public
# reference material is fetched: no exploit/PoC dumps from unknown authors.
set -euo pipefail

# Plain case lookup instead of an associative array: macOS still ships bash 3.2.
KNOWN="PayloadsAllTheThings InternalAllTheThings hacktricks hacktricks-cloud nuclei-templates vulhub SecLists"
repo_url() {
  case "$1" in
    PayloadsAllTheThings) echo "https://github.com/swisskyrepo/PayloadsAllTheThings.git" ;;
    InternalAllTheThings) echo "https://github.com/swisskyrepo/InternalAllTheThings.git" ;;
    hacktricks) echo "https://github.com/HackTricks-wiki/hacktricks.git" ;;
    hacktricks-cloud) echo "https://github.com/HackTricks-wiki/hacktricks-cloud.git" ;;
    nuclei-templates) echo "https://github.com/projectdiscovery/nuclei-templates.git" ;;
    vulhub) echo "https://github.com/vulhub/vulhub.git" ;;
    SecLists) echo "https://github.com/danielmiessler/SecLists.git" ;;
    *) echo "" ;;
  esac
}
DEFAULT_SET=(PayloadsAllTheThings InternalAllTheThings hacktricks hacktricks-cloud nuclei-templates vulhub)

command -v git >/dev/null 2>&1 || { echo "git is required" >&2; exit 1; }

target="${1:-${SCOPEWEAVER_KNOWLEDGE_DIR:-$PWD/knowledge}}"
[ $# -gt 0 ] && shift
if [ $# -gt 0 ]; then names=("$@"); else names=("${DEFAULT_SET[@]}"); fi

mkdir -p "$target"
echo "Knowledge base: $target"
failed=0
for name in "${names[@]}"; do
  url="$(repo_url "$name")"
  if [ -z "$url" ]; then
    echo "  ! unknown collection: $name (known: $KNOWN)" >&2
    failed=1
    continue
  fi
  dest="$target/$name"
  if [ -d "$dest/.git" ]; then
    echo "  - updating $name"
    git -C "$dest" pull --ff-only --quiet || { echo "  ! update failed: $name" >&2; failed=1; }
  else
    echo "  - cloning $name"
    git clone --depth 1 --quiet "$url" "$dest" || { echo "  ! clone failed: $name" >&2; failed=1; }
  fi
done

echo "Done. Workers pick it up on their next intent (no restart needed)."
echo "Non-default location? Set SCOPEWEAVER_KNOWLEDGE_DIR=$target or knowledge_dir in config.json."
exit "$failed"
