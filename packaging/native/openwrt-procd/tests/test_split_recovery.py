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
        source += r'''
happy_split_uci() {
    [ "$SAVED_FILES" != REFUSE ] || return 1
    [ "$SAVED_FILES" = "$EFFECTIVE_FILES" ] || return 1
    [ -n "$SAVED_FILES" ] || { echo legacy; return; }
    printf 'split %s %s\n' "$APP" "$SAVED_FILES" | tr 'A-F' 'a-f'
}
recovery_config "$APP" "$FILES"
'''
        for saved, effective, expected in (
            (FILES, FILES, 0),
            (FILES.upper(), FILES.upper(), 0),
            ("REFUSE", FILES, 1),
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
