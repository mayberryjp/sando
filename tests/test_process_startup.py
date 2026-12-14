import ast
import configparser
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import DEFAULT, patch

ROOT = Path(__file__).resolve().parents[1]


class ProcessStartupTests(unittest.TestCase):
    def test_collector_startup_does_not_create_dns_or_ntp_allowlist_entries(self):
        from src.processes import collector

        for enabled in (1, "1"):
            with self.subTest(enabled=enabled), patch.multiple(
                collector,
                create_table=DEFAULT,
                initialize_ignorelist_database=DEFAULT,
                update_config_setting=DEFAULT,
                delete_aged_synthetics=DEFAULT,
                init_configurations_from_variable=DEFAULT,
                store_machine_unique_identifier=DEFAULT,
                store_version=DEFAULT,
                store_site_name=DEFAULT,
                get_config_settings=DEFAULT,
                check_update_database_schema=DEFAULT,
                delete_aged_dbperformance=DEFAULT,
                log_info=DEFAULT,
                handle_netflow_v5=DEFAULT,
            ) as mocks, patch.object(
                collector, "SITE", "TEST", create=True
            ), patch.object(
                collector.os.path,
                "exists",
                side_effect=lambda path: not str(path).endswith(".py"),
            ), patch(
                "src.database.ignorelist.insert_ignorelist_entry"
            ) as insert_entry, patch.object(
                collector, "insert_ignorelist_entry", create=True
            ) as bound_insert_entry:
                mocks["get_config_settings"].return_value = {
                    "StartCollector": 1,
                    "BypassLocalDnsDetection": enabled,
                    "ApprovedLocalDnsServersList": "192.0.2.53",
                    "ApprovedAuthoritativeDnsServersList": "1.1.1.1,8.8.8.8",
                    "BypassLocalNtpDetection": enabled,
                    "ApprovedLocalNtpServersList": "192.0.2.123",
                    "ApprovedNtpStratumServersList": "198.51.100.123",
                }

                collector.main()

                insert_entry.assert_not_called()
                bound_insert_entry.assert_not_called()
                mocks["initialize_ignorelist_database"].assert_called_once_with()
                mocks["handle_netflow_v5"].assert_called_once_with()
                mocks["update_config_setting"].assert_any_call(
                    "CollectorInitialized", 1, silent=True
                )

    def supervised_modules(self):
        config = configparser.ConfigParser()
        config.read(ROOT / "src" / "super.conf")
        modules = []
        for section in config.sections():
            if section.startswith("program:"):
                command = config[section]["command"].split()
                self.assertEqual(command[:2], ["python", "-m"])
                modules.append(command[2])
        self.assertTrue(modules)
        return modules

    def test_source_modules_are_not_empty(self):
        for path in (ROOT / "src").rglob("*.py"):
            if path.name == "__init__.py":
                continue
            with self.subTest(module=str(path.relative_to(ROOT))):
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
                self.assertTrue(tree.body, "Source module has been emptied")

    def test_supervised_modules_have_startup_code(self):
        main_guard = ast.dump(ast.parse('__name__ == "__main__"', mode="eval").body)
        for module in self.supervised_modules():
            path = ROOT.joinpath(*module.split(".")).with_suffix(".py")
            with self.subTest(module=module):
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
                guards = [
                    node
                    for node in tree.body
                    if isinstance(node, ast.If) and ast.dump(node.test) == main_guard
                ]
                self.assertTrue(guards, "Missing python -m startup guard")
                self.assertTrue(
                    any(
                        isinstance(node, ast.Call)
                        for guard in guards
                        for statement in guard.body
                        for node in ast.walk(statement)
                    ),
                    "Startup guard has no startup call",
                )

    def test_supervised_imports_resolve_in_clean_interpreter(self):
        code = (
            "import ast\n"
            "from pathlib import Path\n"
            "from src.database.actions import insert_action\n"
            "from src.database.dnsqueries import insert_dns_queries_batch\n"
            "assert callable(insert_action)\n"
            "assert callable(insert_dns_queries_batch)\n"
            f"for name in {self.supervised_modules()!r}:\n"
            "    path = Path(*name.split('.')).with_suffix('.py')\n"
            "    tree = ast.parse(path.read_text(encoding='utf-8'))\n"
            # Resolve real imports without executing process-level loops/listeners.
            "    tree.body = [node for node in tree.body "
            "if isinstance(node, (ast.Import, ast.ImportFrom))]\n"
            "    exec(compile(tree, str(path), 'exec'), "
            "{'__name__': name, '__package__': name.rpartition('.')[0]})\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", code],
            cwd=ROOT,
            capture_output=True,
            text=True,
            timeout=30,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
