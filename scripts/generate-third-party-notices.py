#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Generate the full third-party license bundle for NoLSC release artifacts.

Reads the locked crates.io dependencies from rust/Cargo.lock, gathers the
license/notice files shipped in each crate archive (using the local cargo
registry cache when available, otherwise downloading from crates.io), and
writes a self-contained THIRD_PARTY_LICENSES.md containing the license texts.

Run with `make licenses` after updating rust/Cargo.lock.
"""

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

LICENSE_FILE_RE = re.compile(
    r"^(LICEN[CS]E|COPYING|NOTICE|COPYRIGHT|UNLICENSE)([._-].*)?$",
    re.IGNORECASE,
)

RUNTIME_COMPONENTS = """\
## Runtime image components (non-crate)

The runtime container images are based on OpenResty and include or depend on:
- OpenResty, Nginx, and lua-resty-* modules: BSD-2-Clause
- LuaJIT, Lua, lua-cjson: MIT
- OpenSSL 3: Apache-2.0
- PCRE2: BSD-3-Clause
- zlib: Zlib
- Debian/Alpine base OS packages: their respective licenses; retain their
  notices/source offers when redistributing images.

Development/test-only base images (`rust:1.100-*`, `python:3.12-slim`,
`php:8.3-fpm-alpine`) are not part of the NoLSC runtime program.

Bundled native code is covered by the crate archives below (for example LMDB
in `lmdb-master-sys` and zstd in `zstd-sys`).
"""


def parse_lockfile(lock_path):
    text = Path(lock_path).read_text(encoding="utf-8")
    packages = []
    for block in text.split("[[package]]")[1:]:
        name_m = re.search(r'^name\s*=\s*"([^"]+)"', block, re.MULTILINE)
        version_m = re.search(r'^version\s*=\s*"([^"]+)"', block, re.MULTILINE)
        source_m = re.search(r'^source\s*=\s*"([^"]+)"', block, re.MULTILINE)
        checksum_m = re.search(r'^checksum\s*=\s*"([^"]+)"', block, re.MULTILINE)
        if not (name_m and version_m and source_m):
            continue
        source = source_m.group(1)
        if not source.startswith("registry+https://github.com/rust-lang/crates.io-index"):
            continue
        packages.append({
            "name": name_m.group(1),
            "version": version_m.group(1),
            "checksum": checksum_m.group(1) if checksum_m else "",
        })
    packages.sort(key=lambda p: (p["name"].lower(), p["version"]))
    return packages


def find_local_crate(name, version):
    candidates = []
    cargo_home = os.environ.get("CARGO_HOME")
    if cargo_home:
        candidates.append(Path(cargo_home))
    candidates.append(Path.home() / ".cargo")
    candidates.append(Path("/usr/local/cargo"))
    for home in candidates:
        src_root = home / "registry" / "src"
        if not src_root.is_dir():
            continue
        for registry_dir in src_root.iterdir():
            crate_dir = registry_dir / f"{name}-{version}"
            if crate_dir.is_dir():
                return crate_dir
    return None


def parse_crate_metadata(toml_text):
    license_expr = ""
    repository = ""
    try:
        import tomllib
        data = tomllib.loads(toml_text)
        pkg = data.get("package", {})
        if isinstance(pkg.get("license"), str):
            license_expr = pkg["license"]
        if isinstance(pkg.get("repository"), str):
            repository = pkg["repository"]
        elif isinstance(pkg.get("homepage"), str):
            repository = pkg["homepage"]
    except Exception:
        lic_m = re.search(r'^\s*license\s*=\s*"([^"]+)"', toml_text, re.MULTILINE)
        repo_m = re.search(r'^\s*repository\s*=\s*"([^"]+)"', toml_text, re.MULTILINE)
        if lic_m:
            license_expr = lic_m.group(1)
        if repo_m:
            repository = repo_m.group(1)
    return license_expr, repository


def read_license_files_from_dir(crate_dir):
    files = []
    for path in sorted(crate_dir.rglob("*")):
        if not path.is_file() or not LICENSE_FILE_RE.match(path.name):
            continue
        if path.stat().st_size > 2 * 1024 * 1024:
            continue
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rel = path.relative_to(crate_dir).as_posix()
        files.append((rel, content))
    cargo_toml = crate_dir / "Cargo.toml"
    metadata_text = cargo_toml.read_text(encoding="utf-8", errors="replace") if cargo_toml.is_file() else ""
    return metadata_text, files


def download_crate(name, version, checksum, cache_dir):
    cache_dir.mkdir(parents=True, exist_ok=True)
    dest = cache_dir / f"{name}-{version}.crate"
    if dest.is_file():
        if not checksum or hashlib.sha256(dest.read_bytes()).hexdigest() == checksum:
            return dest
        dest.unlink()
    url = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
    req = urllib.request.Request(url, headers={"User-Agent": "nolsc-license-generator/1.0"})
    with urllib.request.urlopen(req, timeout=120) as response:
        data = response.read()
    if checksum:
        actual = hashlib.sha256(data).hexdigest()
        if actual != checksum:
            raise RuntimeError(f"checksum mismatch for {name} {version}: {actual} != {checksum}")
    fd, tmp_path = tempfile.mkstemp(prefix=f".{name}-{version}-", suffix=".part", dir=cache_dir)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
        os.replace(tmp_path, dest)
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
    return dest


def read_license_files_from_archive(archive_path, name, version):
    files = []
    metadata_text = ""
    with tarfile.open(archive_path, "r:gz") as tar:
        members = tar.getmembers()
        root_prefix = None
        for member in members:
            if member.isfile() and member.name.endswith("/Cargo.toml") and member.name.count("/") == 1:
                root_prefix = member.name[:-len("Cargo.toml")]
                extracted = tar.extractfile(member)
                if extracted is not None:
                    metadata_text = extracted.read().decode("utf-8", errors="replace")
                break
        if root_prefix is None:
            root_prefix = f"{name}-{version}/"
        for member in members:
            if not member.isfile() or member.size > 2 * 1024 * 1024:
                continue
            if not member.name.startswith(root_prefix):
                continue
            rel = member.name[len(root_prefix):]
            if not rel or not LICENSE_FILE_RE.match(Path(rel).name):
                continue
            extracted = tar.extractfile(member)
            if extracted is None:
                continue
            content = extracted.read().decode("utf-8", errors="replace")
            files.append((rel, content))
    files.sort(key=lambda item: item[0])
    return metadata_text, files


def fetch_repository_license_files(repository):
    """Fallback for crates that do not bundle license files in their archive."""
    if not repository:
        return []
    match = re.match(r"https?://github\.com/([^/]+)/([^/#?]+)", repository)
    if not match:
        return []
    owner, repo = match.group(1), match.group(2)
    if repo.endswith(".git"):
        repo = repo[:-4]
    api_url = f"https://api.github.com/repos/{owner}/{repo}/contents/"
    req = urllib.request.Request(api_url, headers={"User-Agent": "nolsc-license-generator/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=60) as response:
            entries = json.load(response)
    except Exception:
        return []
    if not isinstance(entries, list):
        return []
    candidates = [
        entry for entry in entries
        if entry.get("type") == "file" and LICENSE_FILE_RE.match(entry.get("name", ""))
    ]
    if not candidates:
        candidates = [
            entry for entry in entries
            if entry.get("type") == "file" and entry.get("name", "").upper() == "AUTHORS"
        ]
    files = []
    for entry in sorted(candidates, key=lambda item: item.get("name", "")):
        download_url = entry.get("download_url")
        if not download_url:
            continue
        file_req = urllib.request.Request(
            download_url, headers={"User-Agent": "nolsc-license-generator/1.0"}
        )
        try:
            with urllib.request.urlopen(file_req, timeout=60) as response:
                content = response.read().decode("utf-8", errors="replace")
        except Exception:
            continue
        files.append((f"repository/{entry['name']}", content))
    return files


def collect_crate(pkg, cache_dir):
    name, version = pkg["name"], pkg["version"]
    local_dir = find_local_crate(name, version)
    if local_dir is not None:
        metadata_text, files = read_license_files_from_dir(local_dir)
        source = "local"
    else:
        archive = download_crate(name, version, pkg.get("checksum", ""), cache_dir)
        metadata_text, files = read_license_files_from_archive(archive, name, version)
        source = "crates.io"
    license_expr, repository = parse_crate_metadata(metadata_text)
    if not files:
        files = fetch_repository_license_files(repository)
    return {
        "name": name,
        "version": version,
        "license": license_expr,
        "repository": repository,
        "files": files,
        "source": source,
    }


def render(packages, results, lockfile):
    license_texts = {}
    text_order = []
    for res in results:
        for fname, content in res["files"]:
            normalized = content.strip()
            if not normalized:
                continue
            digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
            if digest not in license_texts:
                license_texts[digest] = {"text": normalized, "used_by": [], "id": None}
                text_order.append(digest)
            license_texts[digest]["used_by"].append(f"{res['name']} {res['version']} ({fname})")

    for idx, digest in enumerate(text_order, 1):
        license_texts[digest]["id"] = f"T{idx}"

    lines = []
    lines.append("# Third-Party Licenses and Notices\n")
    lines.append("Generated from `rust/Cargo.lock` by `scripts/generate-third-party-notices.py`.")
    lines.append("Do not edit by hand; run `make licenses` after updating Rust dependencies.\n")
    lines.append("NoLSC itself is licensed under the GNU General Public License v3.0 or")
    lines.append("later (`GPL-3.0-or-later`); see [LICENSE](LICENSE). All third-party")
    lines.append("licenses below are compatible with GPL-3.0-or-later. When redistributing")
    lines.append("NoLSC, including container images, preserve this file and the full license")
    lines.append("texts it contains.\n")
    lines.append("## Rust crates\n")
    lines.append(f"Locked external crates from `{lockfile}` ({len(packages)} packages):\n")
    lines.append("| Crate | Version | License | Repository | License files |")
    lines.append("| :--- | :--- | :--- | :--- | :--- |")
    for res in results:
        license_cell = res["license"] or "see license files"
        repo_cell = f"<{res['repository']}>" if res["repository"] else "-"
        if res["files"]:
            files_cell = ", ".join(f"`{fname}`" for fname, _ in res["files"])
        else:
            files_cell = "not bundled (see repository)"
        lines.append(
            f"| `{res['name']}` | {res['version']} | {license_cell} | {repo_cell} | {files_cell} |"
        )
    lines.append("")
    lines.append(RUNTIME_COMPONENTS)
    lines.append("## License texts\n")
    for digest in text_order:
        entry = license_texts[digest]
        lines.append(f"### {entry['id']}\n")
        lines.append("Used by: " + ", ".join(entry["used_by"]) + "\n")
        fence = "````" if "```" in entry["text"] else "```"
        lines.append(f"{fence}text")
        lines.append(entry["text"])
        lines.append(fence)
        lines.append("")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Generate full third-party license notices.")
    parser.add_argument("--lockfile", default="rust/Cargo.lock", help="Path to Cargo.lock")
    parser.add_argument("--output", default="THIRD_PARTY_LICENSES.md", help="Output markdown file")
    parser.add_argument(
        "--cache-dir",
        default=os.environ.get(
            "NOLSC_CRATE_CACHE",
            os.path.join(os.path.expanduser("~"), ".cache", "nolsc", "crates"),
        ),
        help="Cache directory for downloaded .crate archives",
    )
    parser.add_argument("--jobs", type=int, default=8, help="Parallel downloads")
    args = parser.parse_args()

    packages = parse_lockfile(args.lockfile)
    if not packages:
        print(f"No external crates found in {args.lockfile}", file=sys.stderr)
        return 1
    cache_dir = Path(args.cache_dir)
    results = [None] * len(packages)
    errors = []

    def worker(index, pkg):
        try:
            return index, collect_crate(pkg, cache_dir), None
        except Exception as exc:  # pragma: no cover - network/filesystem failure
            return index, None, exc

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futures = [pool.submit(worker, i, pkg) for i, pkg in enumerate(packages)]
        for fut in concurrent.futures.as_completed(futures):
            index, result, exc = fut.result()
            if exc is not None:
                pkg = packages[index]
                errors.append(f"{pkg['name']} {pkg['version']}: {exc}")
            else:
                results[index] = result

    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    output = render(packages, results, args.lockfile)
    Path(args.output).write_text(output, encoding="utf-8")
    print(f"Wrote {args.output} ({len(packages)} crates, {len(output)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
