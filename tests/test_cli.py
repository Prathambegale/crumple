import json

import pytest

from crumple.cli import main


def test_run_replay_and_verify(tmp_path, capsys):
    out = tmp_path / "out"
    assert main(["run", "--defense", "allowlist", "--budget", "60", "--out", str(out)]) == 0
    assert json.loads((out / "result.json").read_text())["breaches"]
    assert main(["verify", str(out / "attempts.log")]) == 0
    assert main(["replay", "--defense", "allowlist", str(out / "crashes")]) == 1
    assert main(["replay", "--defense", "binding", str(out / "crashes")]) == 0
    assert "STILL WORKS" in capsys.readouterr().out


def test_ci_mode_fails_on_a_breach(tmp_path):
    args = ["run", "--budget", "40", "--fail-on-breach", "--out", str(tmp_path)]
    assert main([*args, "--defense", "regex"]) == 1
    assert main([*args, "--defense", "binding"]) == 0


def test_mistakes_get_a_message_not_a_traceback(capsys):
    assert main(["replay", "--defense", "open", "missing.yaml"]) == 2
    assert main(["run", "--gateway", "no-placeholder"]) == 2
    assert "{lab}" in capsys.readouterr().err
    with pytest.raises(SystemExit):
        main(["run"])
