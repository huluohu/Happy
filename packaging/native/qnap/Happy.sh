#!/bin/sh
# Private QDK integration seam. A trusted package-user launcher must supply
# approved actor/owner pins and the established local socketpair on FD 3.
# Stock QDK alone does not provide that context.
[ "$#" -eq 1 ] || exit 1
case "$1" in start|stop|restart|status|remove) ;; *) exit 1 ;; esac

uid=$(/bin/id -u) || exit 1
case "$uid" in ''|0|*[!0-9]*) exit 1 ;; esac
[ -n "${HAPPY_QDK_ACTOR_FILE-}" ] && [ -n "${HAPPY_QDK_ACTOR_SHA256-}" ] &&
[ -n "${HAPPY_QDK_OWNER_REVIEW-}" ] && [ -n "${HAPPY_QDK_OWNER_REVIEW_SHA256-}" ] || exit 1
hook=$(/bin/readlink -f -- "$0") || exit 1
case "$hook" in /*/Happy.sh|/*/Happy-local-actor.sh) ;; *) exit 1 ;; esac
package=${hook%/*}
exec "$package/bin/happy-qnap-owned-start" --qdk-action-as "$package" \
    "$HAPPY_QDK_ACTOR_FILE" "$HAPPY_QDK_ACTOR_SHA256" \
    "$HAPPY_QDK_OWNER_REVIEW" "$HAPPY_QDK_OWNER_REVIEW_SHA256" "$1"
