"""Build both guides, their search indexes and the shared API references."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tomllib

ROOT = Path(__file__).resolve().parents[1]
SITE = ROOT / "target" / "site"
TITLES = {"ja": "利用ガイド", "en": "User Guide"}


def build_book(language: str, version: str) -> set[str]:
    dest = SITE / language
    env = {
        **os.environ,
        "MDBOOK_BOOK__TITLE": f"QuantAegis {version} {TITLES[language]}",
        "MDBOOK_BOOK__LANGUAGE": language,
        "MDBOOK_BOOK__SRC": language,
    }
    subprocess.run(
        ["mdbook", "build", "docs", "--dest-dir", str(dest)], cwd=ROOT, env=env, check=True,
    )

    chapters = sorted(
        page.stem
        for page in dest.glob("*.html")
        if page.stem not in {"404", "print", "search", "toc"}
    )
    subprocess.run(
        [
            sys.executable, "-m", "pagefind_bin_extended",
            "--site", str(dest),
            "--glob", "{" + ",".join(chapters) + "}.html",
            "--root-selector", "main",
        ],
        check=True,
    )
    return {name + ".html" for name in [*chapters, "search"]}


def link_languages(books: dict[str, set[str]]) -> None:
    toolbar = '<div class="right-buttons">'
    for lang, pages in books.items():
        for filename in pages:
            links = []
            for code, label in (("ja", "日本語"), ("en", "English")):
                if code == lang:
                    links.append(f'<span lang="{code}" aria-current="page">{label}</span>')
                elif filename in books[code]:
                    links.append(
                        f'<a hreflang="{code}" lang="{code}" href="../{code}/{filename}">{label}</a>'
                    )
                else:
                    links.append("英訳準備中" if code == "en" else "Japanese translation pending")
            name = "言語" if lang == "ja" else "Language"
            nav = f'<nav class="guide-languages" aria-label="{name}">{" ".join(links)}</nav>'
            page = SITE / lang / filename
            html = page.read_text(encoding="utf-8")
            if html.count(toolbar) != 1:
                raise ValueError(f"Expected one mdBook toolbar in {page}")
            page.write_text(html.replace(toolbar, toolbar + nav), encoding="utf-8")


def main() -> None:
    with (ROOT / "Cargo.toml").open("rb") as manifest:
        version = tomllib.load(manifest)["workspace"]["package"]["version"]
    books = {lang: build_book(lang, version) for lang in TITLES}
    link_languages(books)
    # Preserve links shared during the first Japanese preview.
    for filename in books["ja"]:
        url = "ja/" + filename
        (SITE / filename).write_text(
            f'<!doctype html><html lang="ja"><meta charset="utf-8"><title>QuantAegis</title>'
            f'<meta http-equiv="refresh" content="0;url={url}"><a href="{url}">日本語</a></html>',
            encoding="utf-8",
        )

    # Isolate published rustdoc from local builds with private items or extra features.
    cargo_output = ROOT / "target" / "docs-cargo"
    subprocess.run(
        ["cargo", "doc", "--locked", "--no-deps", "--target-dir", str(cargo_output)],
        cwd=ROOT,
        check=True,
    )
    shutil.copytree(cargo_output / "doc", SITE / "rustdoc", dirs_exist_ok=True)
    reference = SITE / "reference"
    reference.mkdir(exist_ok=True)
    for source in (
        "python/quantaegis/_native.pyi",
        "python/quantaegis/__init__.py",
        "crates/quantaegis-ffi/include/quantaegis.h",
        "crates/quantaegis-ffi/examples/smoke.c",
        "wasm/quantaegis.d.ts",
    ):
        shutil.copy2(ROOT / source, reference)


if __name__ == "__main__":
    main()
