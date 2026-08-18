from core.container_detect import running_in_container


def test_false_on_bare_metal_style_root(tmp_path):
    # tmp_path has neither .dockerenv nor proc/1/cgroup
    assert running_in_container(root=tmp_path) is False


def test_true_when_dockerenv_marker_present(tmp_path):
    (tmp_path / ".dockerenv").touch()
    assert running_in_container(root=tmp_path) is True


def test_true_when_cgroup_mentions_docker(tmp_path):
    cgroup_dir = tmp_path / "proc" / "1"
    cgroup_dir.mkdir(parents=True)
    (cgroup_dir / "cgroup").write_text(
        "0::/docker/abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789\n"
    )
    assert running_in_container(root=tmp_path) is True


def test_true_when_cgroup_mentions_containerd(tmp_path):
    cgroup_dir = tmp_path / "proc" / "1"
    cgroup_dir.mkdir(parents=True)
    (cgroup_dir / "cgroup").write_text("0::/system.slice/containerd.service\n")
    assert running_in_container(root=tmp_path) is True


def test_false_when_cgroup_exists_but_mentions_neither(tmp_path):
    cgroup_dir = tmp_path / "proc" / "1"
    cgroup_dir.mkdir(parents=True)
    (cgroup_dir / "cgroup").write_text("0::/user.slice/user-1000.slice\n")
    assert running_in_container(root=tmp_path) is False
