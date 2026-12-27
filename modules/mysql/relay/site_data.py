import re
from datetime import datetime, timedelta

BCRYPT = "./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"


def make_settings(rng):
    values = {
        "max_connections": rng.choice((100, 120, 151, 160, 180, 200, 250, 300)),
        "innodb_buffer_pool_size": rng.choice(("32M", "40M", "48M", "56M", "64M", "72M")),
        "innodb_log_buffer_size": rng.choice(("1M", "2M", "3M", "4M", "6M", "8M", "12M", "16M")),
        "innodb_redo_log_capacity": rng.choice(("16M", "20M", "24M", "28M", "32M", "40M", "48M", "64M")),
        "key_buffer_size": rng.choice(("1M", "2M", "3M", "4M", "6M", "8M", "12M", "16M")),
        "table_definition_cache": rng.choice((400, 450, 500, 600, 700, 800, 1000, 1400)),
        "max_connect_errors": rng.choice((100, 500, 1000, 5000, 10000, 50000, 100000, 1000000)),
        "table_open_cache": rng.choice((200, 256, 300, 400, 500, 512, 600, 800)),
        "thread_cache_size": rng.choice((4, 6, 8, 9, 10, 12, 16, 24)),
        "long_query_time": rng.choice((0.5, 1, 1.5, 2, 3, 5, 8, 10)),
        "innodb_flush_log_at_trx_commit": rng.choice((0, 1, 2)),
        "max_allowed_packet": rng.choice(("16M", "24M", "32M", "48M", "64M")),
    }
    more = {
        "sort_buffer_size": rng.choice(("256K", "512K", "1M")), "join_buffer_size": rng.choice(("256K", "512K", "1M")),
        "tmp_table_size": rng.choice(("8M", "16M", "24M")), "wait_timeout": rng.choice((600, 3600, 7200, 14400)),
        "innodb_io_capacity": rng.choice((200, 400, 1000)), "back_log": rng.choice((80, 128, 256)),
        "read_buffer_size": rng.choice(("128K", "256K")), "open_files_limit": rng.choice((4096, 8192, 10000)),
    }
    values.update((name, more[name]) for name in rng.sample(sorted(more), rng.randint(0, 4)))
    return "[mysqld]\n" + "".join(f"{name} = {value}\n" for name, value in values.items())


def quoted(value):
    if isinstance(value, (int, float)):
        return str(value)
    return "NULL" if value is None else "'" + str(value).replace("\\", "\\\\").replace("'", "''") + "'"


def fill(table, rows):
    columns = ", ".join(f"`{name}`" for name in rows[0])
    values = ",\n".join("(" + ", ".join(map(quoted, row.values())) + ")" for row in rows)
    return f"INSERT INTO `{table}` ({columns}) VALUES\n{values};\n"


def token(rng, size, alphabet=BCRYPT):
    return "".join(rng.choice(alphabet) for _ in range(size))


HASHES = {"laravel": ("2y$12", "2y$10"), "symfony": ("2y$13", "2y$12"), "rails": ("2a$12", "2a$11"), "spring": ("2a$10", "2a$12"),
          "node": ("2b$10", "2b$12")}


def hashed(rng, stack):
    if stack == "django":
        return f"pbkdf2_sha256${{}}${token(rng, 22, BCRYPT[2:])}${token(rng, 43, BCRYPT[2:])}="
    return f"${{}}${token(rng, 53)}"


def singular(name):
    return f"{name[:-3]}y" if name.endswith("ies") else name.removesuffix("s")


# The columns that such rows need, as their author would have declared them
def declared(rng, rows, key, big, link=""):
    out = [f"`id` {key}"]
    for name, value in list(rows[0].items())[1:]:
        if name == link:
            kind = big
        elif isinstance(value, float):
            kind = "decimal(10,2) NOT NULL"
        elif isinstance(value, int):
            kind = "int NOT NULL"
        elif re.fullmatch(r"\d{4}-\d\d-\d\d", value):
            kind = "date NOT NULL"
        elif re.fullmatch(r"[A-Z]{2,3}", value) and all(len(row[name]) == len(value) for row in rows):
            kind = f"char({len(value)}) NOT NULL"
        else:
            sizes = [size for size in (16, 32, 40, 64, 80, 120, 160, 191, 255) if size > max(len(row[name]) for row in rows)]
            kind = f"varchar({rng.choice(sizes[:4])}) NOT NULL"
        out.append(f"`{name}` {kind}")
    return [*out, "PRIMARY KEY (`id`)"]


def at(rng, day):
    return f"{day} {rng.randint(6, 20):02d}:{rng.randint(0, 59):02d}:{rng.randint(0, 59):02d}"


# When the changes of the database were written, from the first to the last
def versions(rng, started, count):
    days = sorted(rng.sample(range(240), count))
    return [datetime(started.year, started.month, started.day, rng.randint(8, 18), rng.randint(0, 59), rng.randint(0, 59))
            + timedelta(days=day) for day in days]


# The tables that the application of the web decoy would have, around the company
# that the MCP decoy also describes
def make_tables(company, stack, rng):
    short = re.sub(r"[^a-z0-9]", "", company.short) or "app"
    single = stack in ("django", "symfony", "spring")
    prefix = f"{short}_" if stack == "django" else ""

    def named(name):
        name = singular(name) if single else name
        return prefix + (name.replace("_", "") if stack == "django" else name)

    names = {topic: named(company.names[topic]) for topic in ("customers", "invoices", "jobs")}
    more = {name: named(name) for name in company.more}
    started = company.today - timedelta(days=rng.randint(905, 1300))
    login_of = rng.choice((lambda a, b: f"{a}.{b}", lambda a, b: f"{a[0]}{b}", lambda a, b: f"{a[0]}.{b}", lambda a, b: f"{a}{b[0]}",
                           lambda a, b: f"{a}_{b}", lambda a, b: f"{b}{a[0]}"))
    domain = f"{short}.{rng.choice(('internal', 'local', 'lan', 'corp', 'intra', 'office'))}"
    cost = str(rng.choice((600000, 720000, 870000, 1000000))) if stack == "django" else rng.choice(HASHES.get(stack, HASHES["node"]))
    seen, people = set(), []
    for person in company.rows["staff"]:
        first, last = person["name"].lower().split(" ")
        login = login_of(first, last)
        while login in seen:
            login += str(rng.randint(2, 9))
        seen.add(login)
        people.append({**person, "login": login, "mail": f"{login}@{domain}", "secret": hashed(rng, stack).format(cost),
                       "since": at(rng, started + timedelta(days=rng.randint(1, 600))),
                       "last": at(rng, person["last_login"])})
    signed = stack in ("django", "rails", "spring")
    key = f"bigint {'' if signed else 'unsigned '}NOT NULL AUTO_INCREMENT"
    if stack == "symfony":
        key = "int NOT NULL AUTO_INCREMENT"
    big = key.replace(" AUTO_INCREMENT", "")
    out = []

    def table(name, columns, rows=()):
        out.append(f"CREATE TABLE `{name}` (\n  " + ",\n  ".join(columns) + "\n) ENGINE=InnoDB;\n")
        if rows:
            out.append(fill(name, rows))

    created = [*names.values(), *more.values()]
    if stack == "laravel":
        steps = ("0001_01_01_000000_create_users_table", "0001_01_01_000001_create_cache_table",
                 "0001_01_01_000002_create_jobs_table", *(f"{started:%Y_%m_%d}_{100000 + n}_create_{name}_table"
                                                          for n, name in enumerate(created)))
        table("migrations", ["`id` int unsigned NOT NULL AUTO_INCREMENT", "`migration` varchar(255) NOT NULL",
                             "`batch` int NOT NULL", "PRIMARY KEY (`id`)"],
              [{"id": n + 1, "migration": step, "batch": 1 if n < 3 else 2} for n, step in enumerate(steps)])
        table("users", [f"`id` {key}", "`name` varchar(255) NOT NULL", "`email` varchar(255) NOT NULL",
                        "`role` varchar(32) NOT NULL", "`password` varchar(255) NOT NULL",
                        "`remember_token` varchar(100) DEFAULT NULL", "`created_at` timestamp NULL DEFAULT NULL",
                        "`updated_at` timestamp NULL DEFAULT NULL", "PRIMARY KEY (`id`)",
                        "UNIQUE KEY `users_email_unique` (`email`)"],
              [{"id": p["id"], "name": p["name"], "email": p["mail"], "role": p["role"], "password": p["secret"],
                "remember_token": token(rng, 60, BCRYPT[2:]) if rng.random() < 0.5 else None,
                "created_at": p["since"], "updated_at": p["last"]} for p in people])
        table("password_reset_tokens", ["`email` varchar(255) NOT NULL", "`token` varchar(255) NOT NULL",
                                        "`created_at` timestamp NULL DEFAULT NULL", "PRIMARY KEY (`email`)"])
        table("failed_jobs", [f"`id` {key}", "`uuid` varchar(255) NOT NULL", "`connection` text NOT NULL",
                              "`queue` text NOT NULL", "`payload` longtext NOT NULL", "`exception` longtext NOT NULL",
                              "`failed_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP", "PRIMARY KEY (`id`)"])
    elif stack == "django":
        steps = (("contenttypes", "0001_initial"), ("auth", "0001_initial"), ("admin", "0001_initial"),
                 ("sessions", "0001_initial"), (short, "0001_initial"),
                 *((short, f"{n + 2:04d}_{name.removeprefix(prefix)}") for n, name in enumerate(created[2:])))
        table("django_migrations", [f"`id` {key}", "`app` varchar(255) NOT NULL", "`name` varchar(255) NOT NULL",
                                    "`applied` datetime(6) NOT NULL", "PRIMARY KEY (`id`)"],
              [{"id": n + 1, "app": app, "name": name, "applied": at(rng, started)}
               for n, (app, name) in enumerate(steps)])
        table("auth_user", ["`id` int NOT NULL AUTO_INCREMENT", "`password` varchar(128) NOT NULL",
                            "`last_login` datetime(6) DEFAULT NULL", "`is_superuser` tinyint(1) NOT NULL",
                            "`username` varchar(150) NOT NULL", "`first_name` varchar(150) NOT NULL",
                            "`last_name` varchar(150) NOT NULL", "`email` varchar(254) NOT NULL",
                            "`is_staff` tinyint(1) NOT NULL", "`is_active` tinyint(1) NOT NULL",
                            "`date_joined` datetime(6) NOT NULL", "PRIMARY KEY (`id`)", "UNIQUE KEY `username` (`username`)"],
              [{"id": p["id"], "password": p["secret"], "last_login": p["last"],
                "is_superuser": int(p["id"] == 1), "username": p["login"], "first_name": p["name"].split(" ")[0],
                "last_name": p["name"].split(" ")[1], "email": p["mail"], "is_staff": int(p["role"] in ("engineer", "it")),
                "is_active": 1, "date_joined": p["since"]} for p in people])
        table("django_session", ["`session_key` varchar(40) NOT NULL", "`session_data` longtext NOT NULL",
                                 "`expire_date` datetime(6) NOT NULL", "PRIMARY KEY (`session_key`)"])
    elif stack == "symfony":
        stamps = versions(rng, started, len(created))
        table("doctrine_migration_versions", ["`version` varchar(191) NOT NULL", "`executed_at` datetime DEFAULT NULL",
                                              "`execution_time` int DEFAULT NULL", "PRIMARY KEY (`version`)"],
              [{"version": f"DoctrineMigrations\\Version{stamp:%Y%m%d%H%M%S}", "executed_at": f"{stamp + timedelta(hours=1):%F %T}",
                "execution_time": rng.randint(12, 240)} for stamp in stamps])
        table("user", ["`id` int NOT NULL AUTO_INCREMENT", "`email` varchar(180) NOT NULL", "`roles` json NOT NULL",
                       "`password` varchar(255) NOT NULL", "`full_name` varchar(255) NOT NULL", "`last_login_at` datetime DEFAULT NULL",
                       "PRIMARY KEY (`id`)", "UNIQUE KEY `UNIQ_IDENTIFIER_EMAIL` (`email`)"],
              [{"id": p["id"], "email": p["mail"], "roles": '["ROLE_ADMIN"]' if p["id"] == 1 else "[]", "password": p["secret"],
                "full_name": p["name"], "last_login_at": p["last"]} for p in people])
        table("messenger_messages", ["`id` bigint NOT NULL AUTO_INCREMENT", "`body` longtext NOT NULL", "`headers` longtext NOT NULL",
                                     "`queue_name` varchar(190) NOT NULL", "`created_at` datetime NOT NULL",
                                     "`available_at` datetime NOT NULL", "`delivered_at` datetime DEFAULT NULL", "PRIMARY KEY (`id`)",
                                     "KEY `IDX_75EA56E0FB7336F0` (`queue_name`)"])
    elif stack == "rails":
        stamps = versions(rng, started, len(created) + 1)
        table("schema_migrations", ["`version` varchar(255) NOT NULL", "PRIMARY KEY (`version`)"],
              [{"version": f"{stamp:%Y%m%d%H%M%S}"} for stamp in stamps])
        table("ar_internal_metadata", ["`key` varchar(255) NOT NULL", "`value` varchar(255) DEFAULT NULL",
                                       "`created_at` datetime(6) NOT NULL", "`updated_at` datetime(6) NOT NULL", "PRIMARY KEY (`key`)"],
              [{"key": "environment", "value": "production", "created_at": at(rng, started), "updated_at": at(rng, started)}])
        table("users", [f"`id` {key}", "`email` varchar(255) NOT NULL DEFAULT ''", "`encrypted_password` varchar(255) NOT NULL DEFAULT ''",
                        "`name` varchar(255) DEFAULT NULL", "`role` varchar(255) DEFAULT NULL",
                        "`reset_password_token` varchar(255) DEFAULT NULL", "`current_sign_in_at` datetime(6) DEFAULT NULL",
                        "`created_at` datetime(6) NOT NULL", "`updated_at` datetime(6) NOT NULL", "PRIMARY KEY (`id`)",
                        "UNIQUE KEY `index_users_on_email` (`email`)"],
              [{"id": p["id"], "email": p["mail"], "encrypted_password": p["secret"], "name": p["name"], "role": p["role"],
                "reset_password_token": None, "current_sign_in_at": p["last"], "created_at": p["since"], "updated_at": p["last"]}
               for p in people])
    elif stack == "spring":
        steps = ("init", *(f"create {name.replace('_', ' ')}" for name in created))
        table("flyway_schema_history", ["`installed_rank` int NOT NULL", "`version` varchar(50) DEFAULT NULL",
                                        "`description` varchar(200) NOT NULL", "`type` varchar(20) NOT NULL", "`script` varchar(1000) NOT NULL",
                                        "`checksum` int DEFAULT NULL", "`installed_by` varchar(100) NOT NULL",
                                        "`installed_on` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP", "`execution_time` int NOT NULL",
                                        "`success` tinyint(1) NOT NULL", "PRIMARY KEY (`installed_rank`)",
                                        "KEY `flyway_schema_history_s_idx` (`success`)"],
              [{"installed_rank": n + 1, "version": str(n + 1), "description": step, "type": "SQL",
                "script": f"V{n + 1}__{step.replace(' ', '_')}.sql", "checksum": rng.randint(-2 ** 31, 2 ** 31 - 1), "installed_by": "root",
                "installed_on": at(rng, started), "execution_time": rng.randint(9, 190), "success": 1} for n, step in enumerate(steps)])
        table("app_user", [f"`id` {key}", "`username` varchar(100) NOT NULL", "`password` varchar(100) NOT NULL",
                           "`email` varchar(255) NOT NULL", "`enabled` bit(1) NOT NULL", "`department` varchar(60) DEFAULT NULL",
                           "`last_login` datetime(6) DEFAULT NULL", "PRIMARY KEY (`id`)", "UNIQUE KEY `uk_app_user_username` (`username`)"],
              [{"id": p["id"], "username": p["login"], "password": p["secret"], "email": p["mail"], "enabled": 1,
                "department": p["role"], "last_login": p["last"]} for p in people])
        table("user_role", ["`user_id` bigint NOT NULL", "`role` varchar(40) NOT NULL", "PRIMARY KEY (`user_id`, `role`)"],
              [{"user_id": p["id"], "role": "ROLE_ADMIN" if p["id"] == 1 else "ROLE_USER"} for p in people])
    else:
        table("knex_migrations", ["`id` int unsigned NOT NULL AUTO_INCREMENT", "`name` varchar(255) DEFAULT NULL",
                                  "`batch` int DEFAULT NULL", "`migration_time` timestamp NULL DEFAULT NULL",
                                  "PRIMARY KEY (`id`)"],
              [{"id": n + 1, "name": f"{started:%Y%m%d}{90000 + n * 7}_{name}.js", "batch": 1,
                "migration_time": at(rng, started)} for n, name in enumerate(("users", *created))])
        table("users", ["`id` int unsigned NOT NULL AUTO_INCREMENT", "`username` varchar(120) NOT NULL",
                        "`email` varchar(255) NOT NULL", "`password_hash` varchar(255) NOT NULL",
                        "`role` varchar(32) NOT NULL", "`last_login` datetime DEFAULT NULL",
                        "`created_at` timestamp NOT NULL DEFAULT CURRENT_TIMESTAMP", "PRIMARY KEY (`id`)",
                        "UNIQUE KEY `users_email_unique` (`email`)"],
              [{"id": p["id"], "username": p["login"], "email": p["mail"], "password_hash": p["secret"],
                "role": p["role"], "last_login": p["last"], "created_at": p["since"]} for p in people])
    link = company.columns["invoices"]["customer_id"]
    contents = [(name, company.renamed(topic)) for topic, name in names.items()] + [(more[name], rows) for name, rows in company.more.items()]
    for name, rows in contents:
        table(name, declared(rng, rows, key, big, link) + ([f"KEY `{name}_{link}` (`{link}`)"] if link in rows[0] else []), rows)
    owner = rng.choice(("company_name", "site_name", "app_name", "organization", "brand", "title", "business_name", "shop_name"))
    settings = {"currency": company.currency, "invoice_due_days": str(rng.choice((14, 15, 30, 45, 60))),
                "support_email": f"{rng.choice(('support', 'help', 'contact', 'info'))}@{domain}", "maintenance_mode": "0",
                "items_per_page": str(rng.choice((10, 20, 25, 50))), "default_language": rng.choice(("en", "en_US", "en-GB")),
                "vat_rate": rng.choice(("20", "19", "21", "7.7", "0.2")), "session_minutes": str(rng.choice((30, 60, 120, 240)))}
    label, value = rng.choice((("name", "value"), ("option_name", "option_value"), ("setting", "value"), ("code", "content"),
                               ("param", "value")))
    table(prefix + (singular if single else str)(rng.choice(("settings", "options", "parameters", "preferences", "configs"))),
          [f"`{label}` varchar(64) NOT NULL", f"`{value}` varchar(255) NOT NULL", f"PRIMARY KEY (`{label}`)"],
          [{label: owner, value: company.brand}] +
          [{label: name, value: settings[name]} for name in rng.sample(sorted(settings), rng.randint(2, 6))])
    return "".join(out)


def make_database(company, stack, database, accounts, application, rng):
    everyone = [(name, secret, "*.*", " WITH GRANT OPTION") for name, secret in accounts.items()]
    if all(application) and application[0] not in accounts:
        everyone.append((*application, f"`{database}`.*", ""))
    out = [f"CREATE DATABASE `{database}`;\n", f"USE `{database}`;\n", make_tables(company, stack, rng)]
    # Without an account of any name, the server refuses unknown users before their password
    out.append(f"CREATE USER ''@'%' IDENTIFIED BY {quoted(token(rng, 24, BCRYPT[2:]))};\n")
    for name, secret, scope, more in everyone:
        out.append(f"CREATE USER {quoted(name)}@'%' IDENTIFIED BY {quoted(secret)};\n"
                   f"GRANT ALL PRIVILEGES ON {scope} TO {quoted(name)}@'%'{more};\n")
    return "".join(out)
