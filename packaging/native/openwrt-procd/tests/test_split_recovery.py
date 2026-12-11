import os
from pathlib import Path
import subprocess
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "check-first-install.sh"
APP = "80dc07a4-b8e9-4d0c-91ef-1cb709a8d956"
FILES = "31cc1034-7667-4a23-81e6-cd8fbbd36510"


class SplitRecoveryChecks(unittest.TestCase):
    def test_restored_pair_checks_both_persisted_and_effective_uci(self):
        source = SCRIPT.read_text().split('if [ "${1:-}" = --verify-split-recovery ]; then', 1)[0]
        self.assertIn("recovery_config() (", source)
        source = source.replace("exec 3< /etc/config/happy", "exec 3< /dev/null")
        source += r'''
uci() {
    case "$*" in
        '-q -c /proc/self/fd -C /dev/null -P /dev/null -t /dev/null get 3.main.storage') echo mounted ;;
        '-q -c /proc/self/fd -C /dev/null -P /dev/null -t /dev/null get 3.main.mount_uuid') echo "$APP" ;;
        '-q -c /proc/self/fd -C /dev/null -P /dev/null -t /dev/null get 3.main.user_files_uuid')
            [ -n "$SAVED_FILES" ] && echo "$SAVED_FILES" ;;
        '-q get happy.main.storage') echo mounted ;;
        '-q get happy.main.mount_uuid') echo "$APP" ;;
        '-q get happy.main.user_files_uuid') [ -n "$EFFECTIVE_FILES" ] && echo "$EFFECTIVE_FILES" ;;
        *) return 99 ;;
    esac
}
recovery_config "$APP" "$FILES"
'''
        for saved, effective, expected in (
            (FILES, FILES, 0),
            (FILES.upper(), FILES, 0),
            ("", "", 1),
            ("", FILES, 1),
            (APP, FILES, 1),
            (FILES, APP, 1),
        ):
            with self.subTest(saved=saved, effective=effective):
                result = subprocess.run(
                    ["/bin/sh"], input=source, text=True, capture_output=True,
                    env={**os.environ, "APP": APP, "FILES": FILES,
                         "SAVED_FILES": saved, "EFFECTIVE_FILES": effective},
                )
                self.assertEqual(result.returncode, expected, result.stderr)
