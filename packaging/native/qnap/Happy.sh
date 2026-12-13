#!/bin/sh
# Private QDK integration seam. A trusted package-user launcher must supply
# approved actor/owner pins and the established local socketpair on FD 3.
# Stock QDK alone does not provide that context.
[ "$#" -eq 1 ] || exit 1
case "$1" in start|stop|restart|status|remove|quiesce) ;; *) exit 1 ;; esac

uid=$(/bin/id -u) || exit 1
case "$uid" in ''|0|*[!0-9]*) exit 1 ;; esac
[ -n "${HAPPY_QDK_ACTOR_FILE-}" ] && [ -n "${HAPPY_QDK_ACTOR_SHA256-}" ] &&
[ -n "${HAPPY_QDK_OWNER_REVIEW-}" ] && [ -n "${HAPPY_QDK_OWNER_REVIEW_SHA256-}" ] || exit 1
hook=$(/bin/readlink -f -- "$0") || exit 1
case "$hook" in /*/Happy.sh|/*/Happy-local-actor.sh) ;; *) exit 1 ;; esac
package=${hook%/*}
# Private manager action only. Keep the same inherited client endpoint
# open across actor checks. Never turn an uncertain stop into another
# stop, an implicit restart, a quit, or permission to change the install.
if [ "$1" = quiesce ]; then
    [ "$hook" = "$package/Happy-local-actor.sh" ] && [ -S /proc/self/fd/3 ] || exit 1
    happy_action() {
        "$package/bin/happy-qnap-owned-start" --qdk-action-as "$package" \
            "$HAPPY_QDK_ACTOR_FILE" "$HAPPY_QDK_ACTOR_SHA256" \
            "$HAPPY_QDK_OWNER_REVIEW" "$HAPPY_QDK_OWNER_REVIEW_SHA256" "$1"
    }
    state=0
    happy_action status || state=$?
    case "$state" in
        0) happy_action stop || exit 1 ;;
        3) ;;
        *) exit 1 ;;
    esac
    state=0
    happy_action status || state=$?
    [ "$state" = 3 ] || exit 1
    printf 'stopped\n' || exit 1
    exit 0
fi
exec "$package/bin/happy-qnap-owned-start" --qdk-action-as "$package" \
    "$HAPPY_QDK_ACTOR_FILE" "$HAPPY_QDK_ACTOR_SHA256" \
    "$HAPPY_QDK_OWNER_REVIEW" "$HAPPY_QDK_OWNER_REVIEW_SHA256" "$1"
