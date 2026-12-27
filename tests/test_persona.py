import ipaddress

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


def routes(tmp_path, monkeypatch, *lines):
    def written(address):
        return ipaddress.IPv4Address(address).packed[::-1].hex().upper()
    path = tmp_path / "route"
    path.write_text("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n" + "".join(
        f"{device}\t{written(network.split('/')[0])}\t00000000\t0001\t0\t0\t0\t"
        f"{written(ipaddress.IPv4Network(network).netmask)}\t0\t0\t0\n" for device, network in lines))
    monkeypatch.setattr(persona, "ROUTES", path)


def test_the_network_of_the_shells_stays_until_another_one_needs_it(tmp_path, monkeypatch):
    env, web = tmp_path / ".env", tmp_path / "web"
    routes(tmp_path, monkeypatch, ("eth0", "0.0.0.0/0"), ("eth0", "192.168.1.0/24"), ("docker0", "172.17.0.0/16"))
    subnet = persona.ensure(env, web)[0]["SHELL_SUBNET"]
    first = str(ipaddress.IPv4Network(subnet).network_address)
    # Its own bridge, and the routes that some programs add inside it
    routes(tmp_path, monkeypatch, ("eth0", "0.0.0.0/0"), ("melissae-sh0", subnet), (".mirror3", f"{first}/32"), ("tun0", f"{first}/30"))
    assert persona.used_networks() == [] and persona.ensure(env, web)[0]["SHELL_SUBNET"] == subnet
    for other in (subnet, f"{first}/32", "172.16.0.0/12" if first.startswith("172.") else f"{first.split('.')[0]}.0.0.0/8"):
        routes(tmp_path, monkeypatch, ("eth0", "0.0.0.0/0"), ("tun0", other))
        drawn = persona.ensure(env, web)[0]["SHELL_SUBNET"]
        assert not ipaddress.IPv4Network(drawn).overlaps(ipaddress.IPv4Network(other))
        env.write_text(env.read_text().replace(f"SHELL_SUBNET={drawn}", f"SHELL_SUBNET={subnet}"))
