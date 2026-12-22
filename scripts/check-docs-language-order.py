#!/usr/bin/env python3
"""Check that generic documentation presents TypeScript before Rust."""

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import List, Optional, Tuple


REPO = Path(__file__).resolve().parent.parent
DOCS = REPO / "docs"
CODE_GROUP = re.compile(r"<CodeGroup>(.*?)</CodeGroup>", re.DOTALL)
CODE_FENCE = re.compile(r"^\s*```(\S+)(?:\s+([^\n]+))?", re.MULTILINE)
EXCLUDED_PREFIXES = (
    Path("changelog"),
    Path("sdk/rust"),
    Path("sdk/typescript"),
    Path("sdk/python"),
    Path("sdk/go"),
    Path("sdk/ruby"),
)


def language(lexer: str, label: Optional[str]) -> Optional[str]:
    """Return the SDK language represented by a labeled code fence."""

    clean_label = label.strip() if label else ""
    if lexer == "typescript" or clean_label == "TypeScript":
        return "typescript"
    if lexer == "rust" or clean_label == "Rust":
        return "rust"
    return None


def check_code_groups() -> Tuple[List[str], int]:
    """Find generic code groups that put Rust before TypeScript."""

    failures = []
    checked = 0
    for path in sorted(DOCS.rglob("*.mdx")):
        relative = path.relative_to(DOCS)
        # Desktop has one more path component for the selected runtime.
        parts = relative.parts[2:] if relative.parts[0] == "desktop" else relative.parts[1:]
        if any(
            parts[: len(prefix.parts)] == prefix.parts
            for prefix in EXCLUDED_PREFIXES
        ):
            continue

        text = path.read_text()
        for group in CODE_GROUP.finditer(text):
            languages = [
                detected
                for fence in CODE_FENCE.finditer(group.group(1))
                if (detected := language(fence.group(1), fence.group(2))) is not None
            ]
            if "typescript" not in languages or "rust" not in languages:
                continue

            checked += 1
            if languages.index("rust") < languages.index("typescript"):
                line = text.count("\n", 0, group.start()) + 1
                failures.append(f"{relative}:{line}: place TypeScript before Rust")

    return failures, checked


def check_navigation() -> List[str]:
    """Check each environment independently, including nested SDK navigation."""

    config = json.loads((DOCS / "docs.json").read_text())
    failures = []
    registered = set()
    openapi_dirs = set()
    homepage = "getting-started/introduction"
    platforms = {
        "Native VM": "desktop/native",
        "Wasm VM": "desktop/wasm",
        "Mobile": "mobile",
        "Browser": "web",
        "Cloud": "cloud",
    }
    environments = set(platforms.values())
    sections = {
        "Overview": "getting-started",
        **platforms,
        "Enterprise": "enterprise",
        "Playground": "playground",
    }
    checked_sdks = set()

    # Guide groups examples by task. Each variant keeps its platform URL.
    def topic(page):
        return re.sub(r"^(desktop/(native|wasm)|cloud|web|mobile)/", "", page)

    # All variants must be siblings so switching platforms preserves the topic.
    topic_groups = {}

    def visit(items, owner, sdk_languages=False):
        for item in items:
            if isinstance(item, str):
                if item in registered:
                    failures.append(f"docs.json: repeated page {item}")
                registered.add(item)
                if owner == "guide" and item != owner:
                    if not any(item.startswith(prefix + "/how-to/") for prefix in environments):
                        failures.append(f"docs.json: only examples belong in Examples: {item}")
                elif owner == "changelog":
                    if not (item.startswith("changelog/") or item.startswith("migrations/")):
                        failures.append(f"docs.json: only releases and migrations belong in Changelog: {item}")
                elif owner in environments and item.startswith(owner + "/how-to/"):
                    failures.append(f"docs.json: example belongs in Examples: {item}")
                elif owner in environments and (
                    item.startswith(owner + "/changelog/") or item.startswith(owner + "/migrations/")
                ):
                    failures.append(f"docs.json: release or migration belongs in Changelog: {item}")
                elif item != owner and not item.startswith(owner + "/"):
                    failures.append(f"docs.json: {item} is outside {owner}/")
                continue
            if sdk_languages and not item.get("icon"):
                failures.append(f"docs.json: missing SDK language icon for {item.get('group')}")
            if "openapi" in item:
                openapi_dir = item["openapi"]["directory"].rstrip("/")
                if not item["openapi"]["directory"].startswith(owner + "/"):
                    failures.append(f"docs.json: API output is outside {owner}/")
                openapi_dirs.add(openapi_dir)
                continue
            children = item.get("pages", [])
            if item.get("group") == "SDKs":
                checked_sdks.add(owner)
                if not children or not isinstance(children[0], dict) or children[0].get("group") != "TypeScript":
                    failures.append(f"docs.json: {owner} SDKs must start with TypeScript")
            visit(children, owner, item.get("group") == "SDKs")

    tabs = config["navigation"]["tabs"]
    if [tab["tab"] for tab in tabs] != [
        "Overview",
        "Desktop",
        "Mobile",
        "Browser",
        "Cloud",
        "Examples",
        "Changelog",
        "Enterprise",
        "Playground",
    ]:
        failures.append("docs.json: unexpected top-level navigation")
    for tab in tabs:
        if tab["tab"] == "Examples":
            groups = tab.get("groups", [])
            if [group["group"] for group in groups] != ["Examples"]:
                failures.append("docs.json: Examples must contain only the Examples group")
            if not groups or groups[0].get("pages", [])[:1] != ["guide"]:
                failures.append("docs.json: Examples must open the example list")
            for group in groups:
                for item in group.get("pages", []):
                    if isinstance(item, dict) and item.get("group") in platforms:
                        failures.append(f"docs.json: group {group['group']} by task before platform")
                    if isinstance(item, str):
                        continue
                    for page in item.get("pages", []):
                        if not isinstance(page, str):
                            failures.append(f"docs.json: list topics directly under {item['group']}")
                        elif topic_groups.setdefault(topic(page), item["group"]) != item["group"]:
                            failures.append(f"docs.json: split topic {topic(page)} between sidebar groups")
            visit(groups, "guide")
            continue
        if tab["tab"] == "Changelog":
            visit(tab.get("groups", []), "changelog")
            continue
        # Each Desktop option owns a separate set of references.
        if tab["tab"] == "Desktop":
            menu = tab.get("menu", [])
            if [option["item"] for option in menu] != ["Native VM", "Wasm VM"]:
                failures.append("docs.json: expected both Desktop runtimes")
        for entry in tab.get("menu", [tab]):
            label = entry.get("item", tab["tab"])
            if label in sections:
                visit(entry.get("groups", []), sections[label])

    if checked_sdks != environments:
        failures.append(f"docs.json: check SDK groups for {sorted(checked_sdks ^ environments)}")

    files = {str(p.relative_to(DOCS).with_suffix("")) for p in DOCS.rglob("*.mdx")}
    # Every example should have one row, one icon, and all its working links.
    icons = {symbol.get("id") for symbol in ET.parse(DOCS / "images/recipes/tools.svg").getroot()}
    for prefix in ("", "desktop/native/", "desktop/wasm/"):
        index = prefix + "how-to/overview" if prefix else "guide"
        catalog = (DOCS / (index + ".mdx")).read_text()
        expected = {
            page for page in files
            if page.startswith(prefix) and "/how-to/" in page and not page.endswith("/overview")
        }
        listed, topics = set(), set()
        for row in re.findall(r"<li>(.*?)</li>", catalog, re.DOTALL):
            links = re.findall(r'<a href="/([^"]+)"', row)
            names = {topic(link) for link in links}
            if len(names) != 1 or topics & names or len(links) != len(set(links)):
                failures.append(f"{index}: expected one row per example, got {links}")
            topics.update(names)
            listed.update(links)
            symbol = re.search(r'tools\.svg#([^"]+)', row)
            if row.count('className="msb-mark') != 1 or (symbol and symbol[1] not in icons):
                failures.append(f"{index}: check the icon for {links}")
        for page in sorted(listed ^ expected):
            failures.append(f"{index}: unexpected or missing example link /{page}")

    for page in sorted(files ^ registered):
        failures.append(f"docs.json: page missing from navigation or disk: {page}")

    # The chooser, Guide and Enterprise overview connect several environments. Platform
    # guides can link to global resources but should stay within their own tree.
    def environment(page):
        return next((root for root in environments if page.startswith(root + "/")), None)

    for page in sorted(files - {homepage}):
        owner = environment(page)
        if owner is None:
            continue
        text = (DOCS / (page + ".mdx")).read_text()
        for link in re.findall(r"""(?:\]\(|href=["'])/([^"')\s#?]+)""", text):
            target = environment(link)
            if target is not None and target != owner:
                failures.append(f"{page}: link leaves {owner}/: /{link}")
            if link.startswith(("vm/", "wasm/")):
                failures.append(f"{page}: use a platform URL instead of /{link}")

    # Old bookmarks must resolve directly, including after a second move.
    redirects = config.get("redirects", [])
    sources = {row["source"] for row in redirects}
    if len(sources) != len(redirects):
        failures.append("docs.json: repeated redirect source")
    for row in redirects:
        source = row["source"]
        target = row["destination"].split("#")[0]
        if source.lstrip("/") in files or target in sources:
            failures.append(f"docs.json: redirect hides a page or forms a chain: {source}")
        if (
            target.startswith("/")
            and ":" not in target
            and target[1:] not in files
            and not any(target[1:].startswith(d + "/") for d in openapi_dirs)
        ):
            failures.append(f"docs.json: missing redirect destination: {target}")
    return failures


def main() -> int:
    """Run all TypeScript-first documentation checks."""

    failures, checked = check_code_groups()
    failures.extend(check_navigation())
    if failures:
        for failure in failures:
            print(f"error: {failure}", file=sys.stderr)
        return 1

    print(f"checked {checked} multilingual code groups and SDK navigation")
    return 0


if __name__ == "__main__":
    sys.exit(main())
