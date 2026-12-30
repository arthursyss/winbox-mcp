#!/usr/bin/env python3
"""Prepare a release without bypassing protected main (PR + auto-merge) and tag after merge.

Flow (recommended with protected main):
  1) python scripts/prepare_release.py patch
       Fetches origin/main, creates branch release/vX.Y.Z, bumps Cargo.toml + Cargo.lock,
       runs cargo test, pushes the branch, opens a PR and enables auto-merge (squash).
       PR merges by itself as soon as both CI checks pass.
  2) After that PR is merged on GitHub:
     python scripts/prepare_release.py --tag-only
       Updates local main, tags merged HEAD as vX.Y.Z and pushes the tag as you -> starts release.yml.

Useful flags:
  --dry-run       show the full plan, touch nothing
  --local-only    only create the local release branch + commit (no push/PR, no branch switch back)
  --skip-tests    skip cargo test --workspace --lib before commit (CI still runs tests on the PR)
"""
import argparse
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def run(cmd, check=True, capture=False):
    res = subprocess.run(cmd, cwd=ROOT, text=True, capture_output=capture)
    if check and res.returncode != 0:
        out = (res.stdout or "") + (res.stderr or "")
        raise SystemExit(f"command failed ({' '.join(cmd)}):\n{out}")
    return res


def current_version() -> str:
    raw = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    m = re.search(r'(?ms)^\[workspace\.package\]\n.*?^version = "(\d+\.\d+\.\d+)"', raw)
    if not m:
        raise SystemExit("could not find [workspace.package] version in Cargo.toml")
    return m.group(1)


def bump_semver(ver: str, kind: str) -> str:
    maj, mino, pat = (int(x) for x in ver.split("."))
    if kind == "major":
        return f"{maj + 1}.0.0"
    if kind == "minor":
        return f"{maj}.{mino + 1}.0"
    return f"{maj}.{mino}.{pat + 1}"


def remote_tag_exists(tag: str) -> bool:
    res = run(["git", "ls-remote", "--tags", "origin", f"refs/tags/{tag}"], capture=True, check=False)
    return bool((res.stdout or "").strip())


def ensure_clean():
    dirty = (run(["git", "status", "--porcelain"], capture=True).stdout or "").strip()
    if dirty:
        raise SystemExit("working tree nao esta limpo; commite ou guarde suas mudancas primeiro.\n" + dirty)


def push_with_auth(ref: str):
    helper = ["-c", "credential.helper=", "-c", "credential.helper=!gh auth git-credential"]
    first = run(["git", *helper, "push", "origin", ref], check=False, capture=True)
    if first.returncode != 0:
        run(["git", "push", "origin", ref])


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("bump", nargs="?", choices=["patch", "minor", "major"], help="semver part to bump")
    ap.add_argument("--dry-run", action="store_true", help="print plan without changing anything")
    ap.add_argument("--local-only", action="store_true", help="create local branch+commit only; do not push or open PR")
    ap.add_argument("--skip-tests", action="store_true", help="skip local cargo test (CI on PR still runs full tests)")
    ap.add_argument("--tag-only", action="store_true", help="after release PR merged: update main, tag v<version> and push tag")
    opts = ap.parse_args()

    if opts.tag_only:
        if opts.bump:
            ap.error("--tag-only nao combina com argumento bump")
        branch = (run(["git", "rev-parse", "--abbrev-ref", "HEAD"], capture=True).stdout or "").strip()
        if branch != "main":
            raise SystemExit(f"--tag-only espera voce na branch main (atual: {branch})")
        if not opts.dry_run:
            ensure_clean()
            run(["git", "pull", "--ff-only", "origin", "main"])
        ver = current_version()
        tag = f"v{ver}"
        if remote_tag_exists(tag):
            raise SystemExit(f"tag {tag} ja existe no GitHub; nada a fazer.")
        print(f"Plano (--tag-only): git pull --ff-only origin main (se nao dry-run), tag anotada {tag} no HEAD atual e push da tag.")
        if opts.dry_run:
            return
        run(["git", "tag", "-a", tag, "-m", tag])
        push_with_auth(tag)
        print(f"OK: tag {tag} enviada — GitHub Actions release.yml vai compilar e publicar a Release com checksums.")
        return

    if not opts.bump:
        ap.error("informe patch|minor|major (ou use --tag-only)")

    start_branch = (run(["git", "rev-parse", "--abbrev-ref", "HEAD"], capture=True).stdout or "main").strip()
    if not opts.dry_run:
        ensure_clean()
        run(["git", "fetch", "origin"])
    origin_cargo = (run(["git", "show", "origin/main:Cargo.toml"], capture=True).stdout or "")
    m = re.search(r'(?ms)^\[workspace\.package\]\n.*?^version = "(\d+\.\d+\.\d+)"', origin_cargo)
    if not m:
        raise SystemExit("could not read version from origin/main Cargo.toml")
    cur = m.group(1)
    nxt = bump_semver(cur, opts.bump)
    tag = f"v{nxt}"
    branch_name = f"release/{tag}"
    if remote_tag_exists(tag):
        raise SystemExit(f"tag {tag} ja existe no GitHub; puxe origin/main e tente outra versao (alguem pode ter release mais novo).")

    print(f"Plano: a partir de origin/main ({cur}) -> {nxt} na branch {branch_name}, commit + push + PR com auto-merge.")
    if opts.dry_run:
        print(f"Apos merge automatico do PR na main: git checkout main && python scripts/prepare_release.py --tag-only")
        return

    run(["git", "checkout", "-B", branch_name, "origin/main"])
    try:
        cargo_toml = ROOT / "Cargo.toml"
        raw = cargo_toml.read_text(encoding="utf-8")
        block = re.search(r'(?ms)^(\[workspace\.package\]\n.*?)^version = "\d+\.\d+\.\d+"', raw)
        assert block, "workspace.package version line not found"
        span = block.group(0)
        new_span = re.sub(r'^version = "\d+\.\d+\.\d+"', f'version = "{nxt}"', span, flags=re.M)
        updated = raw[:block.start(1)] + new_span + raw[block.end(0):]
        cargo_toml.write_text(updated, encoding="utf-8")
        run(["cargo", "check", "-p", "winbox-mcp", "--quiet"])
        if not opts.skip_tests:
            run(["cargo", "test", "--workspace", "--lib"])
        run(["git", "add", "Cargo.toml", "Cargo.lock"])
        run(["git", "commit", "-m", f"chore(release): {tag}"])
        if not opts.local_only:
            push_with_auth(branch_name)
            res = run(["gh", "pr", "create", "--base", "main", "--head", branch_name, "--title", f"chore(release): {tag}", "--body", f"Release {tag} (bump {cur} -> {nxt}). Auto-merge ativado: entra na main quando o CI Windows + Linux passar."], check=False, capture=True)
            pr_out = ((res.stdout or "") + (res.stderr or "")).strip()
            print(pr_out)
            merge_res = run(["gh", "pr", "merge", branch_name, "--auto", "--squash"], check=False, capture=True)
            if merge_res.returncode != 0:
                print("Aviso ao ativar auto-merge: " + ((merge_res.stdout or "") + (merge_res.stderr or "")).strip())
            print(f"\nPR de release {tag} aberto com auto-merge. Quando os checks CI ficarem verdes ele entra na main sozinho.")
            print(f"Depois do merge, rode na sua maquina: git checkout main && python scripts/prepare_release.py --tag-only")
        else:
            print(f"OK: branch local {branch_name} criada com commit {tag} (--local-only).")
    finally:
        if not opts.local_only:
            run(["git", "checkout", start_branch])


if __name__ == "__main__":
    main()
