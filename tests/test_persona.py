import pytest

import persona


@pytest.mark.parametrize("line, changed", [
    ("SHELL_PASSWORD=user123", False),
    ("SHELL_PASSWORD=P@ss#1!", False),
    ("SHELL_PASSWORD=P@ss$1", False),
    ("SHELL_PASSWORD='P@ss$word #1'", False),
    ('SHELL_PASSWORD="two words #1"', False),
    ("SHELL_PASSWORD=P@ss$word", True),
    ("SHELL_PASSWORD=P@ss$$1", True),
    ("SHELL_PASSWORD=P@ss #1", True),
    ('SHELL_PASSWORD="P@ss${x}"', True),
    ('SHELL_PASSWORD="a\\nb"', True),
    ("#SHELL_PASSWORD=P@ss$word", False),
    ("WEB_BRAND=a$b", False),
])
def test_password_that_docker_compose_would_change(line, changed):
    assert persona.changed_by_compose([line]) == (["SHELL_PASSWORD"] if changed else [])


def test_pinned_password_is_refused_until_it_is_quoted(tmp_path):
    env, web = tmp_path / ".env", tmp_path / "web"
    env.write_text("SHELL_USER=admin\nSHELL_PASSWORD=P@ss$word\n")
    errors = persona.ensure(env, web)[2]
    assert len(errors) == 1 and errors[0].startswith("SHELL_PASSWORD")
    env.write_text("SHELL_USER=admin\nSHELL_PASSWORD='P@ss$word'\n")
    values, _, errors = persona.ensure(env, web)
    assert not errors and values["SHELL_PASSWORD"] == "P@ss$word"
    env.write_text("SHELL_PASSWORD=P@ss$word\n")
    assert not persona.ensure(env, web, rotate=True)[2]


@pytest.mark.parametrize("user, password", persona.SHELL_ACCOUNTS + persona.FTP_ACCOUNTS)
def test_shipped_accounts_can_be_drawn(user, password):
    assert user not in persona.RESERVED_USERS and (user, password) not in persona.RETIRED
    assert persona._quote_ok(password)
