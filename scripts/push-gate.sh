#!/usr/bin/env bash
# Run the quick gates on this branch, and push only if they passed.
#
#   scripts/push-gate.sh [<git push args>]
#
# The quick gates are `mise run check` and `mise run test`. CI runs the slow ones
# side by side on every pull request (itest, parity-regression, leakcheck,
# fuzz-regression), and scripts/merge-gate.sh merges nothing they have not
# passed. Arguments go to `git push`; without any the branch is pushed to origin
# under its own name, whatever its upstream (a worktree made from origin/main
# tracks main).
#
# The gates run on the working tree and the push sends HEAD, so a tree with
# anything uncommitted or untracked is refused before either.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

# A slow clock fails gh's TLS, live DNSSEC and every deadline test.
# chronyc is asked only while chronyd answers it; a host whose clock another
# daemon keeps (systemd-timesyncd) is asked through timedatectl instead.
if command -v chronyc >/dev/null && tracking=$(chronyc tracking 2>/dev/null); then
	off=$(awk '/^System time/ {print $4}' <<<"$tracking")
	if awk -v o="${off:-0}" 'BEGIN {exit !(o > 1)}'; then
		echo "push-gate: the clock is ${off}s off NTP; run: sudo chronyc makestep" >&2
		exit 1
	fi
elif command -v timedatectl >/dev/null; then
	# Only chronyc measures an offset, so only it refuses. timedatectl says
	# whether the kernel was told it is synchronised, which a correct clock
	# kept by a hypervisor or openntpd is not, so its "no" is a warning.
	case "$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)" in
	yes) ;;
	no) echo "push-gate: timedatectl says the clock is not NTP-synchronised; deadline tests and gh's TLS fail on a skewed one" >&2 ;;
	*) echo "push-gate: neither chronyc nor timedatectl can say how the clock stands; not checking it" >&2 ;;
	esac
fi

if [ -n "$(git status --porcelain)" ]; then
	git status --short >&2
	echo "push-gate: commit or remove these first: the gates would test them and the push would not send them" >&2
	exit 1
fi

git fetch -q origin
# Every file the branch changes. One you did not touch means the base moved
# under the commit (a `reset --soft` onto a newer main reverts its merges).
echo "== files this branch changes against origin/main"
git diff --stat origin/main...HEAD
behind=$(git rev-list --count HEAD..origin/main)
[ "$behind" = 0 ] || echo "note: $behind commit(s) behind origin/main; the merge gate will ask for a rebase"

mise run check ::: test

if [ $# -eq 0 ]; then
	set -- -u origin HEAD
fi
git push "$@"
