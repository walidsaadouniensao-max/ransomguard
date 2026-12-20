"""Unit tests for simulator/ransim.py (owner B). Everything runs in pytest's tmp_path."""
import hashlib
import os
from pathlib import Path

import pytest

from simulator import benign, ransim
from simulator.ransim import PathGuardError, guard, resolve_root


def _hashes(root: Path) -> dict[str, str]:
    return {
        p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def _symlink_or_skip(link: Path, target: Path, is_dir: bool = False) -> None:
    try:
        os.symlink(target, link, target_is_directory=is_dir)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks need admin or Developer Mode on Windows")


@pytest.fixture
def lab(tmp_path):
    root = resolve_root(tmp_path / "testlab")
    ransim.init_lab(root, files=30, seed=1)
    return root


# ---------------------------------------------------------------- path guard

def test_guard_accepts_paths_inside_root(lab):
    assert guard(lab, "docs/a.txt") == (lab / "docs" / "a.txt").resolve()
    assert guard(lab, lab / "x" / "y.docx").is_relative_to(lab)


@pytest.mark.parametrize("bad", ["../escape.txt", "docs/../../escape.txt", "..", "."])
def test_guard_rejects_dotdot_escapes(lab, bad):
    with pytest.raises(PathGuardError):
        guard(lab, bad)


def test_guard_rejects_absolute_path_outside(lab, tmp_path):
    with pytest.raises(PathGuardError):
        guard(lab, tmp_path / "outside.txt")
    with pytest.raises(PathGuardError):
        guard(lab, Path(os.path.abspath(os.sep)) / "Windows" / "win.ini")


def test_guard_rejects_prefix_trick(lab, tmp_path):
    # testlab2 starts with the same string as testlab but is NOT inside it
    with pytest.raises(PathGuardError):
        guard(lab, tmp_path / "testlab2" / "f.txt")


def test_guard_rejects_symlinked_file(lab, tmp_path):
    outside = tmp_path / "secret.txt"
    outside.write_text("do not touch")
    _symlink_or_skip(lab / "link.txt", outside)
    with pytest.raises(PathGuardError):
        guard(lab, "link.txt")


def test_guard_rejects_symlinked_dir(lab, tmp_path):
    outdir = tmp_path / "outdir"
    outdir.mkdir()
    _symlink_or_skip(lab / "linkdir", outdir, is_dir=True)
    with pytest.raises(PathGuardError):
        guard(lab, "linkdir/file.txt")


def test_root_through_symlink_is_refused(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    _symlink_or_skip(tmp_path / "alias", real, is_dir=True)
    with pytest.raises(PathGuardError):
        resolve_root(tmp_path / "alias")


def test_dangerous_roots_are_refused():
    with pytest.raises(PathGuardError):
        resolve_root(os.path.abspath(os.sep))  # C:\ or /
    with pytest.raises(PathGuardError):
        resolve_root(Path.home())
    with pytest.raises(PathGuardError):
        resolve_root(ransim.REPO_ROOT)


def test_non_empty_folder_without_marker_is_refused(tmp_path):
    victim = tmp_path / "my_documents"
    victim.mkdir()
    (victim / "thesis.docx").write_bytes(b"precious")
    with pytest.raises(PathGuardError):
        ransim.init_lab(resolve_root(victim), files=5, seed=1)
    assert (victim / "thesis.docx").read_bytes() == b"precious"


# ---------------------------------------------------------------- encrypt / decrypt

def test_generates_requested_files(tmp_path):
    root = resolve_root(tmp_path / "gen")
    ransim.init_lab(root, files=300, seed=42)
    files = list(ransim.iter_lab_files(root))
    assert len(files) == 300
    assert {p.suffix for p in files} == {".docx", ".xlsx", ".txt"}
    assert (root / ".key").is_file()


@pytest.mark.parametrize("mode", ["fast", "intermittent"])
def test_encrypt_then_decrypt_restores_identical_hashes(lab, tmp_path, mode):
    sentinel = tmp_path / "outside.txt"
    sentinel.write_text("untouched")
    before = _hashes(lab)

    r = ransim.run_attack(lab, mode, delay=0)
    assert r["files"] == 30
    locked = [p for p in lab.rglob("*") if p.name.endswith(".locked")]
    assert len(locked) == 30
    assert list(lab.rglob(ransim.NOTE_NAME))
    for p in locked:  # every file really changed
        assert p.read_bytes().startswith(ransim.MAGIC)

    d = ransim.run_decrypt(lab)
    assert d == {"restored": 30, "problems": 0}
    assert _hashes(lab) == before
    assert sentinel.read_text() == "untouched"


def test_intermittent_only_touches_first_4kb(lab):
    big = max(ransim.iter_lab_files(lab), key=lambda p: p.stat().st_size)
    original = big.read_bytes()
    assert len(original) > ransim.INTERMITTENT_BYTES
    ransim.encrypt_file(lab, ransim.load_key(lab), big, intermittent=True)
    blob = big.with_name(big.name + ".locked").read_bytes()
    assert blob.endswith(original[ransim.INTERMITTENT_BYTES:])


def test_cli_decrypt_and_limit(tmp_path):
    root = tmp_path / "cli"
    log = tmp_path / "runs.csv"
    assert ransim.main(["--root", str(root), "--files", "12", "--limit", "5", "--log", str(log)]) == 0
    assert len(list(root.rglob("*.locked"))) == 5
    assert ransim.main(["--root", str(root), "--decrypt"]) == 0
    assert not list(root.rglob("*.locked"))
    assert "fast" in log.read_text()


def test_cli_refuses_outside_root(tmp_path, capsys):
    victim = tmp_path / "real_data"
    victim.mkdir()
    (victim / "a.txt").write_text("x")
    assert ransim.main(["--root", str(victim), "--log", str(tmp_path / "l.csv")]) == 2
    assert "REFUSED" in capsys.readouterr().err
    assert (victim / "a.txt").read_text() == "x"


# ---------------------------------------------------------------- benign.py smoke tests

@pytest.mark.parametrize("profile", ["compress", "backup", "copy"])
def test_benign_profiles_run_inside_their_lab(tmp_path, profile):
    root = tmp_path / "benignlab"
    args = ["--root", str(root), "--profile", profile, "--files", "12", "--count", "5",
            "--log", str(tmp_path / "b.csv")]
    assert benign.main(args) == 0
    assert all(p.resolve().is_relative_to(root.resolve()) for p in root.rglob("*"))
    assert not list(root.rglob("*.locked"))


def test_benign_office_profile(tmp_path):
    root = tmp_path / "benignlab"
    args = ["--root", str(root), "--profile", "office", "--files", "9", "--duration", "0.5",
            "--rate", "50", "--log", str(tmp_path / "b.csv")]
    assert benign.main(args) == 0


def test_attack_skips_files_it_cannot_write(lab, monkeypatch, capsys):
    blocked = sorted(ransim.iter_lab_files(lab))[0]
    real = ransim.encrypt_file

    def fake(root, fernet, path, intermittent):
        if path == blocked:
            raise PermissionError(13, "Permission denied", str(path))
        return real(root, fernet, path, intermittent)

    monkeypatch.setattr(ransim, "encrypt_file", fake)
    r = ransim.run_attack(lab, "fast", delay=0)
    assert r["files"] == 29
    assert blocked.is_file() and not blocked.read_bytes().startswith(ransim.MAGIC)
    assert "skipped" in capsys.readouterr().out


# ---------------------------------------------------------------- benign.py / ransim.py and the agent's canaries

CANARIES = [".~budget_2026.xlsx", "000_contracts.docx"]  # config.yaml agent.canary_names


def _place_canaries(folder: Path) -> None:
    """What the agent does at start in every watched folder."""
    for name in CANARIES:
        (folder / name).write_bytes(b"decoy")


def _benign_args(root: Path, tmp_path: Path, *extra: str) -> list[str]:
    return ["--root", str(root), "--files", "6", "--count", "3", "--log", str(tmp_path / "b.csv"), *extra]


def test_benign_clean_keeps_the_agent_canaries(tmp_path):
    root = tmp_path / "benignlab"
    assert benign.main(_benign_args(root, tmp_path, "--profile", "copy")) == 0
    _place_canaries(root)
    assert benign.main(_benign_args(root, tmp_path, "--clean")) == 0
    assert sorted(p.name for p in root.iterdir()) == sorted([benign.MARKER, *CANARIES])
    assert all((root / n).read_bytes() == b"decoy" for n in CANARIES)


def test_benign_accepts_a_folder_holding_only_canaries(tmp_path):
    root = tmp_path / "benignlab"
    root.mkdir()
    _place_canaries(root)  # the agent started before benign.py's first run
    assert benign.main(_benign_args(root, tmp_path, "--profile", "copy")) == 0
    assert (root / benign.MARKER).is_file()
    assert all((root / n).read_bytes() == b"decoy" for n in CANARIES)


def test_benign_still_refuses_a_folder_with_other_files(tmp_path, capsys):
    root = tmp_path / "documents"
    root.mkdir()
    _place_canaries(root)
    (root / "thesis.docx").write_bytes(b"precious")
    assert benign.main(_benign_args(root, tmp_path, "--profile", "copy")) == 2
    assert "REFUSED" in capsys.readouterr().err
    assert (root / "thesis.docx").read_bytes() == b"precious"
    assert not (root / benign.MARKER).exists()


def test_canary_names_come_from_config_with_a_fallback(monkeypatch):
    assert benign.canary_names is ransim.canary_names  # one shared list
    assert ransim.canary_names() == set(CANARIES)  # read from config.yaml
    monkeypatch.setattr(ransim, "load_canary_names", lambda: set())
    assert ransim.canary_names() == set(CANARIES)  # config unreadable: defaults


def test_ransim_accepts_a_folder_holding_only_canaries(tmp_path):
    root = tmp_path / "testlab"
    root.mkdir()
    _place_canaries(root)  # the agent started before the lab was generated
    assert ransim.init_lab(resolve_root(root), files=5, seed=1) is True
    assert ransim.has_marker(root)
    assert all((root / n).read_bytes() == b"decoy" for n in CANARIES)


def test_ransim_still_refuses_canaries_plus_other_files(tmp_path):
    root = tmp_path / "my_documents"
    root.mkdir()
    _place_canaries(root)
    (root / "thesis.docx").write_bytes(b"precious")
    with pytest.raises(PathGuardError):
        ransim.init_lab(resolve_root(root), files=5, seed=1)
    assert (root / "thesis.docx").read_bytes() == b"precious"
    assert not ransim.has_marker(root)


def test_attack_encrypts_the_canaries_unless_avoid_canary(tmp_path):
    for avoid, expected in ((True, 30), (False, 32)):
        lab = resolve_root(tmp_path / f"testlab_{avoid}")
        ransim.init_lab(lab, files=30, seed=1)
        _place_canaries(lab)
        assert ransim.run_attack(lab, "fast", delay=0, avoid_canary=avoid)["files"] == expected
        canaries_locked = [(lab / (n + ransim.EXT_LOCKED)).exists() for n in CANARIES]
        assert canaries_locked == [not avoid] * len(CANARIES)
