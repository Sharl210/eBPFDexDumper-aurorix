import shlex
import unittest

import run_dump


class BuildDumpCommandTest(unittest.TestCase):
    def test_each_supported_mode_uses_the_current_cli_contract(self) -> None:
        package = "dev.example.target"
        remote = "/data/local/tmp/dex output"
        for mode in ("full", "lifecycle", "maps-only"):
            with self.subTest(mode=mode):
                command = shlex.split(run_dump.build_dump_command(package, remote, mode))
                self.assertEqual(
                    [
                        "/data/local/tmp/eBPFDexDumper",
                        "dump",
                        "-n",
                        package,
                        "-o",
                        f"{remote}/{mode}",
                        "--probe-mode",
                        mode,
                    ],
                    command,
                )
                self.assertNotIn("--no-clean-oat", command)

    def test_rejects_modes_outside_the_cli_enum(self) -> None:
        with self.assertRaises(ValueError):
            run_dump.build_dump_command("dev.example.target", "/tmp/out", "unknown")


if __name__ == "__main__":
    unittest.main()
