# Package-owned read-only gate for a fresh Happy QPKG install. Do not run
# application startup or read, write, invent, or remove either persistent root.
happy_qdk_check_fresh_target() (
    [ "$#" -eq 4 ] && [ "$1" = Happy ] || exit 1
    base=$2
    target=$3
    registry=$4
    case "$base" in /*) ;; *) exit 1 ;; esac
    case "$registry" in /*) ;; *) exit 1 ;; esac
    canonical=$(CDPATH= cd -P -- "$base" && pwd -P) || exit 1
    [ "$canonical" = "$base" ] && [ "$canonical" != / ] || exit 1
    [ "$target" = "$base/Happy" ] || exit 1
    [ ! -e "$target" ] && [ ! -L "$target" ] || exit 1
    [ -f "$registry" ] && [ ! -L "$registry" ] && [ -r "$registry" ] || exit 1
    # Refuse retained registry entries even with no Install_Path and even
    # when the selected destination is absent. An unreadable/missing or empty
    # registry is not evidence of a fresh NAS. Use the same stock awk as QDK.
    LC_ALL=C HAPPY_FRESH_TARGET="$target" /bin/awk '
        BEGIN {
            target = ENVIRON["HAPPY_FRESH_TARGET"]
            if (substr(target, 1, 1) != "/") { found = 1; exit }
        }
        # A byte-order mark can hide the first section from the anchored
        # check. Do not assume the package manager interprets it as we do.
        NR == 1 && /^\357\273\277/ {
            print "Happy QPKG refused: registry starts with a UTF-8 BOM; verify registration before installing."
            found = 1
            exit
        }
        /^[[:space:]]*\[[[:space:]]*[Hh][Aa][Pp][Pp][Yy][[:space:]]*\]/ { found = 1 }
        /^[[:space:]]*\[[^]]+\][[:space:]]*$/ { sections++ }
        # QDK writes these paths even when a package is disabled. A
        # different section retaining them must not gain the new files.
        /^[[:space:]]*[[:alpha:]_]+[[:space:]]*=/ {
            pos = index($0, "=")
            key = tolower(substr($0, 1, pos - 1))
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", key)
            if (key != "install_path" && key != "shell" && key != "alt_shell") next
            value = substr($0, pos + 1)
            gsub(/^[[:space:]]+|[[:space:]]+$/, "", value)
            if (key == "install_path") {
                sub(/\/+$/, "", value)
                if (value == target) found = 1
            } else if (value == (target "/Happy.sh")) found = 1
        }
        END { exit (!sections || found) }
    ' "$registry" >&2 || exit 1
    [ ! -e "$target" ] && [ ! -L "$target" ]
)

happy_qdk_require_fresh_target() {
    if ! happy_qdk_check_fresh_target "${QPKG_NAME-}" "${SYS_QPKG_INSTALL_PATH-}" \
        "${SYS_QPKG_DIR-}" "${SYS_QPKG_CONFIG_FILE-}"; then
        printf '%s\n' 'Happy QPKG refused: an absent and unregistered package target could not be verified.' >&2
        # Do not call the vendor's err_log: it runs restore_config.
        exit 1
    fi
}
