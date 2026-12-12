"""The finder's images. oss-crs reads the manifest from the repository root
(oss-crs/), and the build context is the repository root. The CodeQL bundle
and cull-core's home are fetched once, in the prepare image (build.hcl); the
runner and the codeql builder copy them from it and download nothing."""
import re
from pathlib import Path

FINDER = Path(__file__).resolve().parents[1]
REPO = FINDER.parents[1]
OSS = REPO / "oss-crs"
D = OSS / "dockerfiles"


BUNDLE = D / "cull-bundle.Dockerfile"
USERS = ("codeql-builder.Dockerfile", "runner.Dockerfile")   # images that copy the bundle
SECRETS = {"CULL_GITHUB_TOKEN": ("cull_github_token", "CULL_GITHUB_TOKEN_FILE"),
           "CULL_REGISTRIES_AUTH": ("cull_registries_auth", "CULL_REGISTRIES_AUTH_FILE"),
           "CULL_NETRC": ("cull_netrc", "NETRC")}
SETTINGS = ("CULL_PACKS", "CULL_FRONTENDS", "CULL_CONFIG")


def test_the_prepare_phase_bakes_the_cull_bundle():
    assert "prepare_phase:\n  hcl: oss-crs/build.hcl" in (OSS / "crs.yaml").read_text()
    hcl = (OSS / "build.hcl").read_text()
    assert 'dockerfile = "oss-crs/dockerfiles/cull-bundle.Dockerfile"' in hcl
    assert 'tags       = ["parallax-crs-cull-bundle:${VERSION}"]' in hcl


def test_the_bundle_installs_cull_core_from_its_public_source_and_fetches_locked():
    text = BUNDLE.read_text()
    pin = re.findall(r'^ARG CULL_CORE_PIP="(.*)"$', text, re.M)
    # pinned to cull-core's v1.0.0 release tag
    assert pin == ["cull-core @ git+https://github.com/cloudripper/cull@v1.0.0"]
    assert "TODO" not in text
    assert "cull fetch --home /opt/cull --lock cull/cull.lock --locked --strict" in text
    assert "cull check --offline --strict --home /opt/cull" in text
    assert text.count("codeql-bundle-linux64.tar.gz") == 1


def test_build_and_run_copy_the_bundle_and_fetch_nothing():
    """No CodeQL download, no cull install from the network and no cull fetch
    after prepare: the home and cull itself come from the bundle."""
    for name in USERS:
        text = (D / name).read_text()
        assert "FROM parallax-crs-cull-bundle:${crs_version} AS cull-bundle" in text
        for path in ("/opt/codeql", "/root/.codeql", "/opt/cull"):
            assert f"COPY --from=cull-bundle {path} {path}\n" in text, (name, path)
        code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
        assert "codeql-bundle" not in code and "cull fetch" not in code
        # cull comes from the bundle; the only git install is the pinned
        # cc-fuzzer-core in the runner (CC_FUZZER_PIP)
        assert "github.com/cloudripper/cull" not in code
        git = [ln for ln in code.splitlines() if "git+https" in ln]
        assert git == ([] if name == "codeql-builder.Dockerfile"
                       else [f'ARG CC_FUZZER_PIP="{CC_FUZZER}"']), (name, git)
        assert re.search(r"pip3? install --no-cache-dir --no-index --find-links /tmp/cull-wheelhouse cull-core", text)
        assert "CULL_HOME=/opt/cull\n" in text
        assert "RUN cull check --offline --strict\n" in text
        assert "cull version --json" in text


def test_no_cull_wheel_is_vendored():
    assert not [p for p in REPO.rglob("cull*.whl") if ".venv" not in p.parts]
    for p in list(D.glob("*.Dockerfile")) + [REPO / "scripts" / "vendor-wheels.sh"]:
        text = p.read_text()
        assert "cull-*.whl" not in text and "cull_core-*.whl" not in text, p


CC_FUZZER = "cc-fuzzer-core @ git+https://github.com/cloudripper/cc-fuzzer@v1.0.0"


def test_both_images_install_cc_fuzzer_core_from_the_same_pinned_commit():
    """cc-fuzzer-core 1.0.0 comes from its public source, pinned to the v1.0.0
    tag's commit, in the finder's runner and in the patcher alike; no image
    copies a cc-fuzzer-core wheel."""
    patcher = REPO / "crs" / "crs-patcher-parallax" / "oss-crs" / "patcher.Dockerfile"
    for p in (D / "runner.Dockerfile", patcher):
        text = p.read_text()
        assert re.findall(r'^ARG CC_FUZZER_PIP="(.*)"$', text, re.M) == [CC_FUZZER], p
        assert 'pip3 install --no-cache-dir "$CC_FUZZER_PIP"' in text, p
        assert "cc_fuzzer_core-" not in text, p
    runner = (D / "runner.Dockerfile").read_text()
    assert "COPY crs/cc-fuzzer-crc/ /opt/cc-fuzzer-crc/" in runner
    assert "vendor/wheels" not in runner
    assert not (REPO / "vendor.lock").exists()


def test_cull_settings_pass_through_as_optional_build_args():
    hcl = (OSS / "build.hcl").read_text()
    args = hcl[hcl.index("args = {"):hcl.index("}", hcl.index("args = {"))]
    bundle = BUNDLE.read_text()
    crs = (OSS / "crs.yaml").read_text()
    for knob in SETTINGS:
        assert f"{knob} = {knob}" in re.sub(r" +", " ", args)
        assert f'variable "{knob}" {{ default = "" }}' in hcl
        assert f"ARG {knob}\n" in bundle                   # unset unless given
        assert f'[ -n "${{{knob}:-}}" ]' in bundle and f"|| unset {knob}" in bundle
        assert re.search(rf"^#   {knob}:", crs, re.M)       # declared, commented: optional


def test_cull_credentials_are_buildkit_secrets_handed_over_as_files():
    """Secrets come from the host env as env-type BuildKit secrets: never a
    build arg, an ENV, an interpolated value or a compose entry."""
    hcl = (OSS / "build.hcl").read_text()
    args = hcl[hcl.index("args = {"):hcl.index("}", hcl.index("args = {"))]
    bundle = BUNDLE.read_text()
    for env, (sid, cull_var) in SECRETS.items():
        assert env not in args
        assert "${" + env + "}" not in hcl
        assert f'{env} != "" ? "id={sid},env={env}" : ""' in hcl
        assert f"--mount=type=secret,id={sid},required=false" in bundle
        assert f"export {cull_var}=/run/secrets/{sid}" in bundle
    for name in ("cull-bundle.Dockerfile",) + USERS:
        text = (D / name).read_text()
        assert not re.search(r"^(ARG|ENV)\s+.*(TOKEN|REGISTRIES_AUTH|NETRC)", text, re.M), name
    # the compose examples carry no credential
    for p in (OSS / "example-compose.yaml", REPO / "configs" / "finder-parallax.yaml"):
        assert not re.search(r"^\s+(CULL_GITHUB_TOKEN|CULL_REGISTRIES_AUTH|CULL_NETRC)\S*:", p.read_text(), re.M)
    # and the wrappers load exactly these three from .env
    env = (REPO / "scripts" / "load-local-env.sh").read_text()
    for name in SECRETS:
        assert f"load_root_dotenv_var \"$1\" {name}" in env


def test_registry_entry_points_at_the_repository_root():
    reg = (REPO / "registry" / "parallax.yaml").read_text()
    assert "name: crs-finder-parallax" in reg and "url: https://github.com/cloudripper/parallax-crs.git" in reg
    assert "name: crs-finder-parallax" in (OSS / "crs.yaml").read_text()
    assert (REPO / "docs" / "cull.md").is_file()


def test_finder_rebuilds_name_the_fuzzing_builder():
    """The finder has several target builders; a patched rebuild without a
    builder name keeps no binaries. Both the adapter (env) and the agent's
    run-pov skill must name `build`."""
    assert "CRC_REBUILD_BUILDER: build" in (OSS / "crs.yaml").read_text()
    skill = (FINDER / "crs" / "skills" / "run-pov" / "SKILL.md").read_text()
    for line in skill.splitlines():
        if line.startswith("libCRS apply-patch-build"):
            assert "--builder-name build" in line, line


def test_coverage_build_links_with_lld_and_never_fails_because_of_it():
    """GNU ld took > 45 min on curl's coverage build (OpenSSL test links); lld
    took 6.3 min. A failed coverage build fails the whole target build, so the
    lld attempt must fall back cleanly: restore the trees, return to the
    working directory (the restore deletes it), retry with the default linker,
    and leave no config file behind (all three checked in a target image)."""
    import subprocess
    s = (FINDER / "builder" / "compile_coverage").read_text()
    assert "-fuse-ld=lld" in s and 'clang.cfg' in s
    i_fail = s.index("retrying with the default linker")
    assert 'cd "$here"' in s[i_fail:], "the retry must return to the working directory"
    assert s.index("lld_off") < s.index("libCRS submit-build-output")
    assert "CRC_COVERAGE_LLD" in s
    subprocess.run(["bash", "-n", str(FINDER / "builder" / "compile_coverage")], check=True)


def test_a_coverage_build_that_fails_with_both_linkers_is_skipped_not_fatal(tmp_path):
    """A target whose coverage build cannot link (nginx: its configure rejects
    its own -Wl,--wrap= options once the profile runtime is linked in, with
    lld and with GNU ld) must not fail the whole target build: the output is
    skipped (oss-crs accepts `.coverage.skip`) and the step succeeds; a build
    that works still submits its output."""
    import os
    import subprocess
    script = FINDER / "builder" / "compile_coverage"
    for rc, want in ((1, "skip-build-output coverage"), (0, "submit-build-output")):
        root = tmp_path / f"rc{rc}"
        bin_ = root / "bin"
        bin_.mkdir(parents=True)
        calls = root / "calls"
        for name, body in (("compile", f"echo compile >> {calls}; exit {rc}"),
                           ("libCRS", f'echo "libCRS $*" >> {calls}'),
                           ("clang", "exit 0"), ("ld.lld", "exit 0")):
            (bin_ / name).write_text(f"#!/bin/bash\n{body}\n")
            (bin_ / name).chmod(0o755)
        env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}"}
        for d in ("SRC", "WORK", "OUT"):
            (root / d).mkdir()
            env[d] = str(root / d)
        r = subprocess.run(["bash", str(script)], cwd=root / "SRC", env=env,
                           capture_output=True, text=True)
        log = calls.read_text()
        assert r.returncode == 0, r.stderr
        assert want in log
        assert log.count("compile\n") == (2 if rc else 1)        # lld, then the default linker
        assert not (bin_ / "clang.cfg").exists()


def _stub_run(tmp_path, script_name, stubs):
    """Run builder/<script_name> with stub commands; (returncode, libCRS calls, stderr)."""
    import os
    import subprocess
    root = tmp_path / script_name
    bin_ = root / "bin"
    bin_.mkdir(parents=True)
    calls = root / "calls"
    calls.write_text("")
    for name, body in {"libCRS": f'echo "libCRS $*" >> {calls}', **stubs}.items():
        (bin_ / name).write_text(f"#!/bin/bash\n{body}\n")
        (bin_ / name).chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "CRC_CULL_PHASE": "run"}
    for d in ("SRC", "WORK", "OUT"):
        (root / d).mkdir()
        env[d] = str(root / d)
    r = subprocess.run(["bash", str(FINDER / "builder" / script_name)], cwd=root / "SRC",
                       env=env, capture_output=True, text=True)
    return r.returncode, calls.read_text(), r.stderr


# a cull whose home is complete; it logs its calls next to the others
_CULL = 'echo "cull $*" >> "$(dirname "$0")/../calls"; exit 0'


def test_failed_debug_and_codeql_builds_are_skipped_not_fatal(tmp_path):
    """As with the coverage build, a failed optional build step must not fail
    the whole target build. The debug build falls back to the asan build at
    run time; with no CodeQL database the finder runs without cull's cards."""
    rc, calls, err = _stub_run(tmp_path / "d1", "compile_debug", {"compile": "exit 1", "strip": "exit 0"})
    assert rc == 0 and "libCRS skip-build-output debug" in calls and "submit" not in calls, err
    rc, calls, _ = _stub_run(tmp_path / "d0", "compile_debug", {"compile": "exit 0", "strip": "exit 0"})
    assert rc == 0 and "libCRS submit-build-output" in calls and "skip" not in calls
    rc, calls, err = _stub_run(tmp_path / "q1", "compile_codeql", {"compile": "exit 0", "codeql": "exit 2", "cull": _CULL})
    assert rc == 0, err
    assert "skip-build-output codeql" in calls and "skip-build-output cull" in calls
    assert "submit-build-output" not in calls
    # a database with no db-cpp directory: extraction failed
    rc, calls, err = _stub_run(tmp_path / "q2", "compile_codeql", {"compile": "exit 0", "codeql": "exit 0", "cull": _CULL})
    assert rc == 0 and "skip-build-output codeql" in calls and "submit-build-output" not in calls, err
    # a working database is submitted, and the deferred cull status with it
    rc, calls, err = _stub_run(tmp_path / "q3", "compile_codeql", {
        "compile": "exit 0", "codeql": 'for a; do case $a in --overwrite) ;; esac; done; mkdir -p "$OUT/codeql/db/db-cpp"',
        "cull": _CULL})
    assert rc == 0 and "submit-build-output" in calls and "codeql" in calls and "skip" not in calls, err
    assert "cull check --offline --strict" in calls


def test_codeql_build_fails_loudly_without_cull_or_its_home(tmp_path):
    """A failed scan is a target problem and leaves a status; a missing cull
    or a home an offline scan cannot use is a broken image and fails the step."""
    db = 'mkdir -p "$OUT/codeql/db/db-cpp"'
    rc, calls, err = _stub_run(tmp_path / "c0", "compile_codeql",
                               {"compile": "exit 0", "codeql": db, "cull": _CULL})
    assert rc == 0 and "cull check --offline --strict" in calls, err
    rc, _, err = _stub_run(tmp_path / "c1", "compile_codeql", {"compile": "exit 0", "codeql": db})
    assert rc == 1 and "cull is not installed" in err
    rc, _, err = _stub_run(tmp_path / "c2", "compile_codeql", {
        "compile": "exit 0", "codeql": db,
        "cull": 'echo "missing pack: example" >&2; exit 1'})
    assert rc == 1 and "incomplete for an offline scan" in err and "missing pack: example" in err
    src = (FINDER / "builder" / "compile_codeql").read_text()
    assert "cull scan --offline " in src


def _tree(root):
    """A post-build source tree: sources, generated text, a script, objects,
    archives, shared libraries, ELF executables with and without names that
    look like sources, a file with a space, and a .git directory."""
    import shutil
    elf = Path(shutil.which("true")).read_bytes()
    files = {
        "proj/src/a.c": b"int a;\n", "proj/include/a.h": b"#define A 1\n",
        "proj/config.h": b"#define HAVE_X 1\n", "proj/Makefile": b"all:\n",
        "proj/run tests.sh": b"#!/bin/sh\necho hi\n",
        "proj/README": b"x" * 9000,                 # big text file with no extension
        "proj/src/a.o": elf, "proj/lib/libp.a": b"!<arch>\n" + b"0" * 5000,
        "proj/lib/libp.so": elf, "proj/lib/libp.so.3": elf, "proj/lib/libp.lo": b"lo",
        "proj/test/evptest": elf, "proj/test/my test bin": elf,
        "proj/.git/objects/pack/p.pack": elf,       # .git is left alone
    }
    for rel, data in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)
    return files


KEPT = {"proj/src/a.c", "proj/include/a.h", "proj/config.h", "proj/Makefile", "proj/run tests.sh",
        "proj/README", "proj/.git/objects/pack/p.pack"}


def test_prune_build_artifacts_keeps_text_and_drops_binaries(tmp_path):
    """curl's post-build source tree is 9.4 GB of test executables, its
    coverage copy 15.5 GB. The prune removes objects,
    archives, shared libraries and ELF files of any name, keeps every text
    file (generated headers too) and .git; CRC_PRUNE_SRC=0 keeps everything."""
    import os
    import subprocess
    script = FINDER / "builder" / "prune_build_artifacts"
    root = tmp_path / "on"
    files = _tree(root)
    r = subprocess.run(["bash", str(script), str(root), str(tmp_path / "missing")],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    left = {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()}
    assert left == KEPT, sorted(left ^ KEPT)
    off = tmp_path / "off"
    _tree(off)
    r = subprocess.run(["bash", str(script), str(off)], capture_output=True, text=True,
                       env={**os.environ, "CRC_PRUNE_SRC": "0"})
    assert r.returncode == 0
    assert {str(p.relative_to(off)) for p in off.rglob("*") if p.is_file()} == set(files)


def _builder_bin(root):
    """bin/ holding the real prune helper beside the stubs."""
    import shutil
    b = root / "bin"
    b.mkdir(parents=True, exist_ok=True)
    shutil.copy(FINDER / "builder" / "prune_build_artifacts", b / "prune_build_artifacts")
    return b


def _run_target_build(tmp_path, script, with_helper=True):
    """Run a compile_target with stub compile/libCRS; libCRS records, per
    call, its arguments and the files of the directory it was given."""
    import os
    import shutil
    import subprocess
    root = tmp_path / "t"
    bin_ = _builder_bin(root) if with_helper else root / "bin"
    bin_.mkdir(parents=True, exist_ok=True)
    calls = root / "calls"
    elf = Path(shutil.which("true")).read_bytes()
    for name, body in (("compile", "exit 0"),
                       ("libCRS", f'echo "libCRS $1 $3 :: $(cd "$2" && find . -type f | sort | tr "\\n" " ")" >> {calls}')):
        (bin_ / name).write_text(f"#!/bin/bash\n{body}\n")
        (bin_ / name).chmod(0o755)
    env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}"}
    for d in ("SRC", "WORK", "OUT"):
        (root / d).mkdir()
        env[d] = str(root / d)
    (root / "OUT" / "fuzzer").write_bytes(elf)
    (root / "SRC" / "a.c").write_text("int a;\n")
    (root / "SRC" / "a.o").write_bytes(elf)
    (root / "SRC" / "testbin").write_bytes(elf)
    r = subprocess.run(["bash", str(script)], cwd=root / "SRC", env=env, capture_output=True, text=True)
    return r, root, calls.read_text().splitlines()


def test_target_build_submits_a_pruned_copy_and_keeps_src_whole(tmp_path):
    """compile_target submits $OUT untouched (the harnesses are ELF files),
    then a pruned copy of $SRC as `src`. $SRC itself keeps its objects and
    binaries: oss-crs commits the builder container as the snapshot
    that incremental rebuilds start from."""
    r, root, lines = _run_target_build(tmp_path, FINDER / "builder" / "compile_target")
    assert r.returncode == 0, r.stderr
    assert lines[0].startswith("libCRS submit-build-output build ::") and "./fuzzer" in lines[0]
    assert lines[1].startswith("libCRS submit-build-output src ::")
    assert "./a.c" in lines[1] and "./a.o" not in lines[1] and "./testbin" not in lines[1]
    assert (root / "SRC" / "a.o").exists() and (root / "SRC" / "testbin").exists()


def test_coverage_build_prunes_only_the_source_copies(tmp_path):
    """compile_coverage prunes oss-fuzz's copies of $SRC and $WORK under $OUT,
    never the coverage harnesses at the top of $OUT."""
    import os
    import shutil
    import subprocess
    root = tmp_path / "c"
    bin_ = _builder_bin(root)
    calls = root / "calls"
    env = {**os.environ, "PATH": f"{bin_}:{os.environ['PATH']}", "CRC_COVERAGE_LLD": "0"}
    for d in ("SRC", "WORK", "OUT"):
        (root / d).mkdir()
        env[d] = str(root / d)
    elf_src = shutil.which("true")
    # the stub compile does what oss-fuzz's does for coverage: build, then copy the trees into $OUT
    body = (f'cp {elf_src} "$OUT/fuzzer"; echo "int a;" > "$SRC/a.c"; cp {elf_src} "$SRC/testbin"; '
            f'cp {elf_src} "$WORK/t.o"; cp -rL --parents "$SRC" "$WORK" "$OUT"')
    for name, b in (("compile", body), ("libCRS", f'echo "libCRS $*" >> {calls}'), ("clang", "exit 0")):
        (bin_ / name).write_text(f"#!/bin/bash\n{b}\n")
        (bin_ / name).chmod(0o755)
    r = subprocess.run(["bash", str(FINDER / "builder" / "compile_coverage")], cwd=root / "SRC",
                       env=env, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    out = root / "OUT"
    copy_src, copy_work = Path(str(out) + str(root / "SRC")), Path(str(out) + str(root / "WORK"))
    assert (out / "fuzzer").exists()
    assert (copy_src / "a.c").exists() and not (copy_src / "testbin").exists()
    assert not (copy_work / "t.o").exists()
    assert "submit-build-output" in calls.read_text()


def test_a_missing_or_failing_prune_never_fails_the_target_build(tmp_path):
    """The prune is housekeeping: without the helper (an image built without
    it) compile_target still submits both outputs."""
    rc, calls, err = _stub_run(tmp_path / "np", "compile_target", {"compile": "exit 0"})
    assert rc == 0, err
    assert "submit-build-output" in calls and calls.count("submit-build-output") == 2
    assert "prune failed" in err


def test_prune_copy_keeps_the_tree_and_drops_binaries(tmp_path):
    """--copy SRC DST: DST holds every text file, directory and symlink
    (names with spaces too) and .git whole; no artifact; SRC unchanged.
    CRC_PRUNE_SRC=0 makes a plain copy."""
    import os
    import subprocess
    script = FINDER / "builder" / "prune_build_artifacts"
    src = tmp_path / "src"
    files = _tree(src)
    (src / "proj" / "empty dir").mkdir()
    (src / "proj" / "link.h").symlink_to("include/a.h")
    before = {str(p.relative_to(src)) for p in src.rglob("*")}
    dst = tmp_path / "dst"
    r = subprocess.run(["bash", str(script), "--copy", str(src), str(dst)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    got = {str(p.relative_to(dst)) for p in dst.rglob("*") if p.is_file() and not p.is_symlink()}
    assert got == KEPT, sorted(got ^ KEPT)
    assert (dst / "proj" / "empty dir").is_dir()
    assert (dst / "proj" / "link.h").is_symlink() and os.readlink(dst / "proj" / "link.h") == "include/a.h"
    assert {str(p.relative_to(src)) for p in src.rglob("*")} == before
    off = tmp_path / "off"
    r = subprocess.run(["bash", str(script), "--copy", str(src), str(off)], capture_output=True, text=True,
                       env={**os.environ, "CRC_PRUNE_SRC": "0"})
    assert r.returncode == 0
    assert {str(p.relative_to(off)) for p in off.rglob("*") if p.is_file() and not p.is_symlink()} == set(files)


def test_patcher_target_build_submits_a_pruned_copy(tmp_path):
    """The patcher's compile_target does the same with its own copy of the
    helper (identical to the finder's), and still builds without it."""
    patcher = REPO / "crs" / "crs-patcher-parallax"
    helper = patcher / "bin" / "prune_build_artifacts"
    assert helper.read_bytes() == (FINDER / "builder" / "prune_build_artifacts").read_bytes()
    assert "COPY bin/prune_build_artifacts" in (patcher / "oss-crs" / "builder.Dockerfile").read_text()
    r, root, lines = _run_target_build(tmp_path / "with", patcher / "bin" / "compile_target")
    assert r.returncode == 0, r.stderr
    assert "./a.c" in lines[1] and "./testbin" not in lines[1] and (root / "SRC" / "testbin").exists()
    r, root, lines = _run_target_build(tmp_path / "without", patcher / "bin" / "compile_target", with_helper=False)
    assert r.returncode == 0, r.stderr
    assert "./testbin" in lines[1]                     # no helper: the tree as is
