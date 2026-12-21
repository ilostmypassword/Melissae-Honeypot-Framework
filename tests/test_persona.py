import persona


def run(tmp_path, **kw):
    return persona.ensure(tmp_path / ".env", tmp_path / "persona" / "web", **kw)


def test_draws_every_key_once_and_is_idempotent(tmp_path):
    values, drawn, errors = run(tmp_path, log_gid=1000)
    assert not errors
    assert set(drawn) == set(persona.PERSONA_KEYS)
    assert values["LOG_GID"] == "1000"
    assert (tmp_path / ".env").stat().st_mode & 0o777 == 0o600
    again, drawn2, errors2 = run(tmp_path, log_gid=1000)
    assert not drawn2 and not errors2
    assert {k: again[k] for k in persona.PERSONA_KEYS} == {k: values[k] for k in persona.PERSONA_KEYS}


def test_operator_values_are_kept(tmp_path):
    (tmp_path / ".env").write_text('# mine\nSHELL_USER=alice\nSHELL_PASSWORD=S3cret!\nWEB_BRAND="Acme Corp"\n')
    values, drawn, errors = run(tmp_path)
    assert not errors
    assert values["SHELL_USER"] == "alice" and values["WEB_BRAND"] == "Acme Corp"
    assert "SHELL_USER" not in drawn
    text = (tmp_path / ".env").read_text()
    assert text.startswith("# mine\n") and 'WEB_BRAND="Acme Corp"' in text


def test_shipped_defaults_are_refused(tmp_path):
    (tmp_path / ".env").write_text("SHELL_USER=admin\nSHELL_PASSWORD=telnet\nSHELL_HOSTNAME=ubuntu-server\n"
                                   "FTP_USER=ftpuser\nFTP_PASSWORD=ftppass\n")
    _, _, errors = run(tmp_path)
    joined = " ".join(errors)
    assert "SHELL_USER/SHELL_PASSWORD" in joined and "FTP_USER/FTP_PASSWORD" in joined
    assert "ubuntu-server" in joined
    assert not (tmp_path / "persona").exists()


def test_pools_exclude_retired_pairs_and_system_users():
    for user, password in persona.SHELL_ACCOUNTS + persona.FTP_ACCOUNTS:
        assert (user, password) not in persona.RETIRED
        assert user not in persona.RESERVED_USERS
    for _ in range(300):
        values = persona.draw(persona.PERSONA_KEYS)
        values["LOG_GID"] = "1000"
        assert not persona.validate(values), values


def test_logs_root_never_names_the_framework(tmp_path):
    (tmp_path / ".env").write_text("LOGS_ROOT=/opt/melissae/logs\n")
    _, _, errors = run(tmp_path)
    assert any("LOGS_ROOT" in e for e in errors)


def test_rotate_keeps_logs_location(tmp_path):
    values, _, _ = run(tmp_path)
    rotated, drawn, errors = run(tmp_path, rotate=True)
    assert not errors and "LOGS_ROOT" not in drawn
    assert rotated["LOGS_ROOT"] == values["LOGS_ROOT"]


def test_web_page_is_generated_outside_stamp(tmp_path):
    values, _, _ = run(tmp_path)
    web = tmp_path / "persona" / "web"
    assert [p.name for p in web.iterdir()] == ["index.html"]
    page = (web / "index.html").read_text()
    assert "It works !" not in page and "melissae" not in page.lower()
    for site in persona.WEB_SITES:
        html = persona.render_site(site, "Acme & <Co>")
        assert "<Co>" not in html


def test_env_values_cannot_inject(tmp_path):
    lines, _ = persona.read_env(tmp_path / ".env")
    for bad in ("a$b", "x#y", 'q"', " lead", "back\\slash"):
        try:
            persona.write_env(tmp_path / ".env", lines, {"WEB_BRAND": bad})
        except ValueError:
            continue
        raise AssertionError(f"accepted {bad!r}")
