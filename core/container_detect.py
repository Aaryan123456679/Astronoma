from pathlib import Path


def running_in_container(root: Path = Path("/")) -> bool:
    """Best-effort check for whether the current process is inside a
    container. `root` is injectable so tests can point at a fake filesystem
    instead of the real one."""
    if (root / ".dockerenv").exists():
        return True

    cgroup_path = root / "proc" / "1" / "cgroup"
    if cgroup_path.exists():
        try:
            content = cgroup_path.read_text(errors="ignore")
        except OSError:
            return False
        if "docker" in content or "containerd" in content:
            return True

    return False
