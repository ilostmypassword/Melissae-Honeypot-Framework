import random
import re
from datetime import datetime, timedelta, timezone

# Each company knows only a part of these words, drawn once: a list that every sensor
# would share is what tells them apart from real databases
FIRST_NAMES = tuple("""
Emma Louis Sofia Noah Clara Hugo Lena Adam Ines Paul Marta Jonas Alice Bruno Carla David Elena Felix Greta Henri Ida Jakub
Karin Leo Mia Nils Olga Pedro Rosa Simon Tessa Victor Anna Oscar Julia Marek Nina Tomas Laura Erik Sara Lukas Eva Martin
Camille Antoine Chloe Pierre Manon Julien Lucie Thomas Hannah Maxim Lea Stefan Katrin Jens Heike Uwe Sabine Rolf Giulia
Marco Chiara Luca Paola Matteo Francesca Diego Lucia Javier Carmen Pablo Pilar Joana Rui Beatriz Tiago Ewa Piotr Agnieszka
Pawel Petra Jiri Zuzana Milan Ingrid Lars Astrid Sven Freya Magnus Aino Mikko Emily James Olivia Daniel Grace Michael Ruth
Andrew Helen Robert Claire Kevin Amy Brian Megan Colin Fiona Patrick Sinead Priya Arjun Mei Kenji Leila Omar Amina Yusuf
""".split())
LAST_NAMES = tuple("""
Keller Moreau Rossi Novak Larsen Weber Costa Dubois Meyer Silva Andersen Bakker Conti Dvorak Eriksen Fischer Garcia Horvat
Jansen Kowalski Lambert Marino Nowak Olsen Petit Ricci Schmitt Vidal Bernard Laurent Girard Roux Fontaine Chevalier Gauthier
Perrin Renard Barbier Hoffmann Schulz Wagner Becker Krause Lehmann Vogel Brandt Winkler Sommer Ferrari Greco Gallo Fontana
Caruso Moretti Lopez Martinez Navarro Romero Ortega Molina Santos Ferreira Pereira Almeida Visser Mulder Peeters Janssens
Claes Maes Hansen Nilsen Berg Lindqvist Svensson Holm Lund Virtanen Korhonen Zielinski Wojcik Kaminski Svoboda Prochazka
Kral Nagy Toth Szabo Popescu Ionescu Ivanov Petrov Smith Taylor Walker Hughes Murphy Kelly Campbell Stewart Bennett Foster
Hayes Brooks Reed Coleman Tanaka Sato Chen Wong Patel Sharma Khan Haddad Nassar Demir Yilmaz
""".split())
WORDS = tuple("""
Atlas Borealis Cobalt Delta Ember Fjord Granite Harbor Indigo Juniper Alder Beacon Canyon Dune Everest Fern Glacier Heron
Isola Jade Kite Lagoon Meridian Nimbus Opal Prairie Quarry Raven Solstice Tundra Umber Vista Acorn Amber Anchor Apex Arbor
Aspen Aurora Basalt Birch Bluebird Boulder Bridge Bronze Cedar Cinder Cliff Clover Compass Copper Coral Crest Crown Cypress
Dawn Echo Elm Falcon Flint Forest Fox Garnet Hazel Helix Hill Horizon Ivory Keystone Lantern Laurel Linden Lotus Lynx Maple
Marble Meadow Mesa Mint Mosaic North Oak Oasis Orbit Orchard Osprey Peak Pearl Pine Pioneer Polar Poplar Quartz Ridge River
Robin Rowan Saffron Sage Sierra Silver Slate Sparrow Spruce Sterling Stone Summit Swan Terra Thistle Tide Timber Topaz
Valley Vertex Violet Walnut Willow Zenith Zephyr
""".split())
KINDS = tuple("""
Trading Foods Medical Textiles Transport Energy Studio Tools Logistics Printing Optics Furniture Pharma Motors Plastics
Security Travel Media Paper Cosmetics Consulting Electronics Packaging Interiors Engineering Software Systems Services
Hotels Farms Bakery Wines Coffee Books Sports Garden Metals Glass Ceramics Chemicals Instruments Lighting Construction
Roofing Plumbing Dental Clinics Analytics Events Design Marketing Insurance Partners Holding Group Supplies Imports
Marine Aviation Rentals Recycling Seeds Dairy Fashion Jewelry Toys Music Press Films Labs Robotics Automation
""".split())
SYLLABLES = ("ba be bi bo ca ce co da de di do fa fe fi ga ge go ka ke ki ko la le li lo ma me mi mo na ne ni no pa pe pi po "
             "ra re ri ro sa se si so ta te ti to va ve vi vo za ze zi zo bra bri cla cro dra fle gra kra pla pri sta tra tri vel").split()
ENDINGS = ("nor lia tec dis rix san tis val mar ris lan gen tex sol vik ton dex nia com pro lux net fin mat ora ity eon ium").split()
# What the syllables must not spell
ODD_NAMES = re.compile("fake|bait|trap|lure|decoy|caca|kaka|pipi|zizi|puta|pute|nazi|bite|fica", re.I)
LEGAL_FORMS = {"FR": ("SARL", "SAS", "SA"), "DE": ("GmbH", "AG", "KG"), "ES": ("SL", "SA"), "IT": ("Srl", "SpA"), "NL": ("BV", "NV"),
               "BE": ("BV", "SA"), "PL": ("Sp. z o.o.", "SA"), "GB": ("Ltd", "Limited", "PLC"), "US": ("Inc", "LLC", "Corp"),
               "CA": ("Inc", "Ltd"), "CH": ("AG", "SA"), "SE": ("AB",), "NO": ("AS",), "DK": ("ApS", "A/S"), "FI": ("Oy",),
               "CZ": ("s.r.o.",), "AT": ("GmbH",), "AU": ("Pty Ltd",), "IE": ("Ltd",)}
SUBJECTS = ("Login problem", "Invoice question", "Delivery late", "Change of address", "New user", "Refund request", "Service slow",
            "Export not working", "Contract renewal", "Wrong amount", "Password reset", "Missing item", "Cannot open the file",
            "Duplicate invoice", "Quote request", "Damaged parcel", "Access for a colleague", "VAT number", "Error message",
            "Printer offline", "Update of bank details", "Order not received", "Question about the price", "Remove a user",
            "Report is empty", "Email not received", "Certificate expired", "Return of goods", "Planned maintenance", "Phone number")
PROJECT_KINDS = ("rollout", "audit", "migration", "phase 2", "pilot", "upgrade", "redesign", "training", "integration", "study",
                 "relocation", "review", "extension", "setup")
CARRIER_NAMES = (("North", "Swift", "Euro", "Blue", "Rapid", "City", "Air", "Trans", "Inter", "Prime", "Uni", "Fast", "Red", "Star",
                  "Nova", "Road", "Sky", "Next"),
                 ("Post", "Line", "Cargo", "Van", "Express", "Freight", "Parcel", "Courier", "Ship", "Way", "Route", "Link"))
MARKETS = (("EUR", ("FR", "DE", "ES", "IT", "NL", "BE", "PL")), ("EUR", ("DE", "AT", "NL", "LU", "CZ")),
           ("EUR", ("FR", "BE", "LU", "ES", "PT")), ("GBP", ("GB", "IE", "FR", "NL")), ("USD", ("US", "CA", "MX")),
           ("CHF", ("CH", "DE", "FR", "IT", "LI")), ("SEK", ("SE", "NO", "DK", "FI")), ("CAD", ("CA", "US")),
           ("USD", ("US", "GB", "DE", "AU", "SG")), ("PLN", ("PL", "CZ", "SK", "DE")))
SERVER_KINDS = ("web", "db", "backup", "ci", "files", "mail", "app", "api", "cache", "proxy", "monitor", "git", "dns", "vpn",
                "log", "build")
SSH_USERS = ("deploy", "ansible", "ops", "sysadmin", "automation", "svc-deploy", "infra", "maintenance", "provision", "rundeck")
# What each table is about, the names that it may have, then those of its columns
TABLES = {
    "customers": (("customers", "clients", "accounts", "companies", "organizations", "partners"), {
        "company": ("company", "name", "company_name", "legal_name", "label"), "country": ("country", "country_code", "region"),
        "plan": ("plan", "tier", "offer", "contract_type", "segment"),
        "created_at": ("created_at", "created_on", "since", "signed_on", "customer_since")}),
    "invoices": (("invoices", "bills", "orders", "payments", "sales", "billing"), {
        "customer_id": ("customer_id", "client_id", "account_id", "company_id", "party_id"),
        "amount": ("amount", "total", "amount_due", "total_amount", "net_total"), "currency": ("currency", "currency_code", "cur"),
        "status": ("status", "state", "payment_status"),
        "issued_on": ("issued_on", "invoice_date", "date", "billed_on", "document_date")}),
    "staff": (("staff", "employees", "team", "members", "operators", "personnel"), {
        "name": ("name", "full_name", "display_name", "employee"), "role": ("role", "team", "department", "job_title"),
        "last_login": ("last_login", "last_seen", "last_activity", "seen_on")}),
    "jobs": (("jobs", "job_runs", "tasks", "batch_runs", "scheduled_jobs", "cron_history"), {
        "job": ("job", "name", "task", "job_name"), "host": ("host", "server", "node", "target"),
        "status": ("status", "result", "outcome", "state"), "ran_on": ("ran_on", "started_on", "run_date", "executed_on")}),
}
# One to three of these come on top
MORE_TABLES = ("products", "tickets", "suppliers", "shipments", "contracts", "warehouses", "projects", "vehicles")


# The company that the decoys of one sensor share: the visitor who reads the MCP
# server and the database finds the same servers, customers and invoices
class Company:
    def __init__(self, seed, hostname, brand, bait_user=""):
        # A secret value: the name and the brand are visible, and the source code is public
        rng = self.rng = random.Random(seed or f"{hostname}|{brand}")
        self.hostname, self.brand, self.bait_user = hostname, brand, bait_user
        self.slug = re.sub(r"[^a-z0-9]+", "-", brand.lower()).strip("-") or "portal"
        self.short = self.slug.split("-")[0]
        self.root = rng.choice(("/srv/ops", "/opt/ops", "/srv/automation", "/opt/runbooks", "/srv/infra", "/opt/platform",
                                "/home/ops/shared", f"/srv/{self.short}", f"/opt/{self.short}/ops", "/data/ops", "/srv/it",
                                "/opt/playbooks"))
        self.subnet = rng.choice((f"10.{rng.randint(2, 250)}.{rng.randint(1, 250)}", f"192.168.{rng.randint(2, 250)}",
                                  f"172.{rng.randint(16, 31)}.{rng.randint(1, 250)}"))
        self.ssh_user = rng.choice(SSH_USERS)
        # The first day of the week: decoys started on different days show the same dates
        today = datetime.now(timezone.utc).date()
        self.today = today - timedelta(days=today.weekday())
        self.currency, self.countries = rng.choice(MARKETS)
        self.firms = self.make_firms()
        self.people = self.make_people()
        self.names = {topic: rng.choice(names) for topic, (names, _) in TABLES.items()}
        self.columns = {topic: {column: rng.choice(names) for column, names in columns.items()}
                        for topic, (_, columns) in TABLES.items()}
        self.servers = self.make_servers()
        # By topic, with the names of the source code; tables() gives them as the visitor sees them
        self.rows = self.make_rows()
        self.more = self.make_more()

    def invented(self):
        return self.joined(lambda: "".join(self.rng.choices(SYLLABLES, k=self.rng.choice((1, 2, 2)))) + self.rng.choice(ENDINGS))

    def joined(self, draw):
        while ODD_NAMES.search(name := draw()):
            pass
        return name.capitalize()

    # The name of a customer, in the few forms that this company deals with
    def make_firms(self):
        rng = self.rng
        words, kinds = rng.sample(WORDS, rng.randint(12, 40)), rng.sample(KINDS, rng.randint(8, 24))
        families, ands = rng.sample(LAST_NAMES, rng.randint(10, 40)), rng.choice(("&", "and", "&"))
        forms = rng.choices((
            lambda: f"{rng.choice(words)} {rng.choice(kinds)}",
            self.invented,
            lambda: f"{rng.choice(families)} {rng.choice(kinds)}",
            lambda: f" {ands} ".join(rng.sample(families, 2)),
            lambda: self.joined(lambda: "".join(rng.sample(words, 2))),
            lambda: rng.choice(families)), k=rng.randint(3, 7))
        legal, known = rng.choice((0, 0.2, 0.5, 0.9)), set()

        def firm(country=""):
            name = rng.choice(forms)()
            for _ in range(40):
                if name not in known:
                    break
                name = rng.choice(forms)()
            while name in known:
                name = self.invented()
            known.add(name)
            return f"{name} {rng.choice(LEGAL_FORMS[country])}" if country in LEGAL_FORMS and rng.random() < legal else name
        return firm

    def make_people(self):
        rng = self.rng
        first, last = rng.sample(FIRST_NAMES, rng.randint(16, 48)), rng.sample(LAST_NAMES, rng.randint(20, 60))
        # Their logins put these names together, whole or by the first letter
        return [f"{one} {other}" for one in first for other in last
                if not ODD_NAMES.search(f"{one}{other}{one} {one[0]}{other}{one[0]} {one}{other[0]}")]

    def make_servers(self):
        rng = self.rng
        join, digits, mark = rng.choice(("-", "-", "")), rng.choice((1, 2, 2, 3)), rng.choice(("", "", "", "srv-", f"{self.short[:3]}-"))
        kinds = rng.sample(SERVER_KINDS, rng.randint(4, 7))
        names = [(f"{mark}{kind}{join}{n:0{digits}d}", kind) for kind in kinds
                 for n in range(1, rng.choice((2, 2, 2, 3, 4)))]
        names = sorted((name, kind) for name, kind in names if name != self.hostname)
        hosts = sorted(rng.sample(range(10, 250), len(names)))
        first = {"name": self.hostname, "address": "localhost", "group": rng.choice(("ops", "local", "admin", "tools", "bastion", "main")),
                 "ssh_user": self.bait_user or self.ssh_user}
        return [first, *({"name": name, "address": f"{self.subnet}.{host}", "group": kind, "ssh_user": self.ssh_user}
                         for (name, kind), host in zip(names, hosts))]

    def day(self, age, start=1):
        return (self.today - timedelta(days=self.rng.randint(start, age))).isoformat()

    def make_rows(self):
        rng = self.rng
        plans = rng.choice((("starter", "business", "enterprise"), ("basic", "standard", "premium"), ("bronze", "silver", "gold"),
                            ("small", "medium", "large"), ("free", "pro", "team"), ("essential", "plus", "advanced"),
                            ("retail", "wholesale"), ("monthly", "yearly", "custom")))
        states = rng.choice((("paid", "pending", "overdue"), ("paid", "open", "late"), ("settled", "sent", "reminder"),
                             ("closed", "open", "disputed"), ("PAID", "UNPAID", "OVERDUE"), ("done", "waiting", "cancelled")))
        teams = rng.sample(("support", "sales", "engineer", "finance", "marketing", "operations", "hr", "logistics", "legal",
                            "purchasing", "it", "quality", "admin", "field", "accounting", "warehouse", "product", "security",
                            "customer care", "training"), rng.randint(4, 7))
        tasks = rng.sample(("nightly-backup", "report-export", "log-rotation", "sync-files", "db-dump", "send-reminders",
                            "purge-sessions", "import-orders", "refresh-stats", "cert-renewal", "mail-digest", "stock-update",
                            "archive-invoices", "check-disks", "vacuum-db", "rsync-share", "warm-cache", "rotate-keys",
                            "clean-tmp", "sync-ldap", "export-csv", "send-newsletter", "update-rates", "build-index",
                            "check-links", "snapshot", "payroll-export", "reconcile"), rng.randint(3, 8))
        good, bad = rng.choice((("ok", "failed"), ("success", "error"), ("done", "aborted"), ("OK", "KO"), ("completed", "failed"),
                                ("finished", "timeout")))
        first, step = rng.choice((1, 1, 100, 1000, 1001, 5000, rng.randint(200, 9000))), rng.choice((1, 1, 1, 2, 3))
        highest = rng.choice((900, 2400, 9800, 15000, 48000))
        origins = [rng.choice(self.countries) for _ in range(rng.randint(64, 240))]
        customers = [{"id": first + n * step, "company": self.firms(country), "country": country,
                      "plan": rng.choice(plans), "created_at": self.day(900)} for n, country in enumerate(origins)]
        first = rng.choice((1, 1000, 10000, 20000, 100001, rng.randint(300, 90000)))
        invoices = [{"id": first + n, "customer_id": rng.choice(customers)["id"], "amount": round(rng.uniform(highest / 100, highest), 2),
                     "currency": self.currency, "status": rng.choice((states[0], states[0], states[0], *states[1:])),
                     "issued_on": self.day(400)} for n in range(rng.randint(150, 480))]
        staff = [{"id": n + 1, "name": name, "role": rng.choice(teams), "last_login": self.day(40)}
                 for n, name in enumerate(rng.sample(self.people, rng.randint(9, 46)))]
        first = rng.choice((1, 500, rng.randint(80, 30000)))
        jobs = [{"id": first + n, "job": rng.choice(tasks), "host": rng.choice(self.servers)["name"],
                 "status": rng.choice((good, good, good, good, bad)), "ran_on": self.day(30)} for n in range(rng.randint(36, 130))]
        return {"customers": customers, "invoices": invoices, "jobs": jobs, "staff": staff}

    def make_more(self):
        rng, out = self.rng, {}
        customers = [row["id"] for row in self.rows["customers"]]
        key = self.columns["invoices"]["customer_id"]
        code = rng.choice(("sku", "reference", "code", "part_number"))
        carriers = [f"{rng.choice(CARRIER_NAMES[0])}{rng.choice(('', ' '))}{rng.choice(CARRIER_NAMES[1])}" for _ in range(rng.randint(2, 5))]
        subjects, kinds = rng.sample(SUBJECTS, rng.randint(6, 16)), rng.sample(PROJECT_KINDS, rng.randint(3, 8))
        letters = "".join(rng.choice("ABCDEFGHKLMNPRSTUVWXYZ") for _ in range(rng.randint(2, 3)))
        makers = {
            "products": lambda n: {"id": n, code: f"{letters}-{rng.randint(1000, 99999)}", "price": round(rng.uniform(4, 900), 2),
                                   "stock": rng.randint(0, 900)},
            "tickets": lambda n: {"id": n, key: rng.choice(customers), "subject": rng.choice(subjects),
                "priority": rng.choice(("low", "normal", "normal", "high")), "opened_on": self.day(120)},
            "suppliers": lambda n: {"id": n, "name": self.firms(), "country": rng.choice(self.countries),
                                    "payment_days": rng.choice((15, 30, 45, 60))},
            "shipments": lambda n: {"id": n, key: rng.choice(customers), "carrier": rng.choice(carriers),
                                    "weight_kg": round(rng.uniform(0.2, 140), 1), "sent_on": self.day(90)},
            "contracts": lambda n: {"id": n, key: rng.choice(customers), "monthly_fee": round(rng.uniform(20, 2400), 2),
                                    "starts_on": self.day(900, 300), "months": rng.choice((12, 24, 36))},
            "warehouses": lambda n: {"id": n, "code": f"{rng.choice(self.countries)}{n:02d}", "capacity": rng.randint(4, 90) * 100,
                                     "manager": rng.choice(self.rows["staff"])["name"]},
            "projects": lambda n: {"id": n, key: rng.choice(customers), "title": f"{rng.choice(WORDS)} {rng.choice(kinds)}",
                                   "budget": rng.randint(4, 180) * 1000, "due_on": (self.today + timedelta(days=rng.randint(5, 300))).isoformat()},
            "vehicles": lambda n: {"id": n, "plate": f"{letters}-{rng.randint(100, 999)}-{rng.choice('ABCDEFGH')}{rng.choice('KLMNPRST')}",
                                   "mileage": rng.randint(3, 240) * 1000, "last_service": self.day(360)},
        }
        for name in sorted(rng.sample(MORE_TABLES, rng.randint(1, 3))):
            first = rng.choice((1, 1, 100, rng.randint(10, 4000)))
            size = rng.randint(3, 9) if name == "warehouses" else rng.randint(14, 90)
            out[name] = [makers[name](first + n) for n in range(size)]
        return out

    def renamed(self, topic, rows=None):
        columns = self.columns[topic]
        return [{columns.get(key, key): value for key, value in row.items()} for row in (self.rows[topic] if rows is None else rows)]

    @property
    def tables(self):
        return {**{self.names[topic]: self.renamed(topic) for topic in self.rows}, **self.more}
