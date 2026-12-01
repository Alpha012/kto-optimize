import os
import shutil
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
KTO = (ROOT / "kto.sh").read_text(encoding="utf-8")
BYPASS = (ROOT / "scripts" / "kto-bypass-node.sh").read_text(encoding="utf-8")
BASH = shutil.which("bash")


def run_bash(command: str, timeout: int = 20):
    env = os.environ.copy()
    env.setdefault("PYTHONUTF8", "1")
    return subprocess.run(
        [BASH, "-c", command],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        check=False,
    )


class BypassNodeTests(unittest.TestCase):
    def test_bypass_node_defaults_and_embedded_patch_intact(self):
        self.assertIn('BYPASS_NODE_BUILD="v364"', BYPASS)
        self.assertIn('SCRIPT_BUILD="v364"', KTO)
        self.assertIn("node_port=1337", BYPASS)
        self.assertIn("по умолчанию 1337", BYPASS)
        self.assertNotIn("node_port=1489", BYPASS)
        self.assertIn("vpn_port=14443", BYPASS)
        self.assertIn("base_image=remnawave/node:2.8.0", BYPASS)
        self.assertIn("KTO_VLESS_DISCONNECT_ON_REMOVE", BYPASS)
        self.assertIn("trackQuotaSession", BYPASS)
        self.assertIn("removeQuotaUser", BYPASS)
        self.assertIn("- NET_ADMIN", BYPASS)
        self.assertIn("9c424767bf926c935cea7eb255a8636babc57284516cbcd4956849228b31b471", BYPASS)

    def test_kto_sh_wires_bypass_node_in_node_stack_and_cli(self):
        for needle in (
            'BYPASS_NODE_MANAGER="/usr/local/sbin/kto-bypass-node"',
            "install_bypass_node_manager()",
            "ensure_bypass_node_manager()",
            "bypass_node_menu()",
            "manage_bypass_node()",
            'labels+=("Нода для обходов (Remnawave)")',
            'actions+=("bypass-node")',
            "bypass-node|remnanode-bypass|quota-node) shift; manage_bypass_node",
        ):
            self.assertIn(needle, KTO)

    @unittest.skipUnless(BASH, "bash is unavailable")
    def test_bypass_script_syntax_help_and_validators(self):
        res_syntax = run_bash("bash -n scripts/kto-bypass-node.sh")
        self.assertEqual(res_syntax.returncode, 0, res_syntax.stdout + res_syntax.stderr)

        res_help = run_bash("bash scripts/kto-bypass-node.sh --help")
        self.assertEqual(res_help.returncode, 0, res_help.stdout + res_help.stderr)
        self.assertIn("по умолчанию 1337", res_help.stdout)
        self.assertIn("по умолчанию 14443", res_help.stdout)
        self.assertIn("remnanode-bypass", res_help.stdout)

        # Reject unknown flags cleanly
        res_bad = run_bash("bash scripts/kto-bypass-node.sh install --unknown-flag")
        self.assertNotEqual(res_bad.returncode, 0)
        self.assertIn("Неизвестный параметр", res_bad.stderr)

    @unittest.skipUnless(BASH, "bash is unavailable")
    def test_bypass_node_menu_respects_nine_item_limit_and_node_stack_integration(self):
        snippet = r'''
set -Eeuo pipefail
source <(sed '/^main /d' kto.sh)
header() { :; }
need_root() { :; }
require_node_mode() { :; }
SUDO=()
BOLD= DIM= PURPLE= GREEN= YELLOW= RED= NC=
MACHINE_MODE="node"
NODE_PROFILE="reality_hysteria2"

out_sub="$(bypass_node_menu <<< $'0\n')"
count_sub="$(printf '%s\n' "$out_sub" | grep -cE '^[1-9]\) ' || true)"
printf 'SUB_COUNT=%s\n' "$count_sub"
(( count_sub >= 1 && count_sub <= 9 ))

out_stack="$(node_stack_menu <<< $'0\n')"
count_stack="$(printf '%s\n' "$out_stack" | grep -cE '^[1-9]\) ' || true)"
printf 'STACK_COUNT=%s\n' "$count_stack"
printf '%s\n' "$out_stack"
(( count_stack >= 1 && count_stack <= 9 ))
'''
        res = run_bash(snippet)
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
        self.assertIn("SUB_COUNT=7", res.stdout)
        self.assertIn("STACK_COUNT=7", res.stdout)
        self.assertIn("4) Сгенерировать SSL-сертификат", res.stdout)
        self.assertIn("7) Нода для обходов (Remnawave)", res.stdout)


if __name__ == "__main__":
    unittest.main()
