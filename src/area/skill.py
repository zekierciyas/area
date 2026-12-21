"""Link area's SKILL.md folder, and its companion skills under skills/, into an agent's skills directory
(Claude Code)."""
from __future__ import annotations

import os
from typing import Dict, List, Optional, Tuple

import area

NAME = "area"
COMPANIONS = ("area-logic-review",)     # folders under skills/ in the repository, linked next to the main skill


def default_dir() -> str:
    return os.path.join(os.path.expanduser("~"), ".claude", "skills")


def source_dir() -> Optional[str]:
    """The repository folder that holds SKILL.md, or None for an installed copy without it."""
    root = os.path.abspath(os.path.join(os.path.dirname(area.__file__), "..", ".."))
    return root if os.path.isfile(os.path.join(root, "SKILL.md")) else None


def status(skills_dir: Optional[str] = None) -> Dict[str, object]:
    d = skills_dir or default_dir()
    link = os.path.join(d, NAME)
    src = source_dir()
    if not os.path.lexists(link):
        return {"state": "missing", "link": link, "source": src}
    if not os.path.islink(link):
        return {"state": "foreign", "link": link, "source": src}
    target = os.path.realpath(link)
    ok = src is not None and target == os.path.realpath(src)
    return {"state": "linked" if ok else "other", "link": link, "target": target, "source": src}


def _install_main(skills_dir: Optional[str] = None, force: bool = False) -> str:
    """Create the link. Returns a one-line result. Raises ValueError with a reason on refusal."""
    src = source_dir()
    if src is None:
        raise ValueError("SKILL.md was not found next to this install. Run this from a clone of the "
                         "area repository.")
    st = status(skills_dir)
    link = str(st["link"])
    if st["state"] == "linked":
        return "already linked: %s" % link
    if st["state"] == "foreign":
        raise ValueError("%s exists and is not a link. Move it away first." % link)
    if st["state"] == "other":
        if not force:
            raise ValueError("%s points to %s. Use --force to replace it." % (link, st["target"]))
        os.remove(link)
    os.makedirs(os.path.dirname(link), exist_ok=True)
    os.symlink(src, link)
    return "linked %s -> %s" % (link, src)


def _remove_main(skills_dir: Optional[str] = None) -> str:
    st = status(skills_dir)
    link = str(st["link"])
    if st["state"] == "missing":
        return "nothing to remove: %s" % link
    if st["state"] == "foreign":
        raise ValueError("%s is not a link, so it was left alone." % link)
    os.remove(link)
    return "removed %s" % link


def _companion_links(skills_dir: Optional[str], src: Optional[str]) -> List[Tuple[str, str]]:
    d = skills_dir or default_dir()
    if src is None:
        return []
    return [(os.path.join(d, n), os.path.join(src, "skills", n)) for n in COMPANIONS
            if os.path.isfile(os.path.join(src, "skills", n, "SKILL.md"))]


def install(skills_dir: Optional[str] = None, force: bool = False) -> str:
    """Link the main skill, then its companions. Returns one line per link. Raises ValueError with a reason
    when the main skill cannot be linked; a companion that cannot be linked is reported, not fatal."""
    lines = [_install_main(skills_dir, force)]
    for link, target in _companion_links(skills_dir, source_dir()):
        if os.path.islink(link) and os.path.realpath(link) == os.path.realpath(target):
            continue
        if os.path.lexists(link):
            if os.path.islink(link) and force:
                os.remove(link)
            else:
                lines.append("left %s alone (it exists; use --force to replace a link)" % link)
                continue
        os.symlink(target, link)
        lines.append("linked %s -> %s" % (link, target))
    return "\n".join(lines)


def remove(skills_dir: Optional[str] = None) -> str:
    lines = [_remove_main(skills_dir)]
    for link, target in _companion_links(skills_dir, source_dir()):
        if os.path.islink(link) and os.path.realpath(link) == os.path.realpath(target):
            os.remove(link)
            lines.append("removed %s" % link)
    return "\n".join(lines)
