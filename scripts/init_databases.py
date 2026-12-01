"""
Database Initialization and Seeding Script
Initializes PostgreSQL schemas, triggers, demo users with hashed credentials,
seed business data, and verifies the immudb ledger.
"""

import sys
import random
from datetime import datetime, timezone, timedelta
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR))

import psycopg
from config.settings import settings
from src.vault_db.auth.security import hash_password
from src.vault_db.core.crypto import encrypt_field


DEMO_USERS = [
    {
        "email": "admin@bank.com",
        "full_name": "Chief Security Officer",
        "role": "admin",
        "department": "SecOps",
        "password": "AdminPass123!",
        "api_key": "vlt_key_admin_9a8b7c6d5e4f3a2b",
    },
    {
        "email": "compliance.lead@bank.com",
        "full_name": "Helen Vance",
        "role": "auditor",
        "department": "Regulatory Compliance",
        "password": "AuditorPass123!",
        "api_key": "vlt_key_auditor_5d6e7f8a9b0c1d2e",
    },
    {
        "email": "sarah.auditor@bank.com",
        "full_name": "Sarah Lin",
        "role": "auditor",
        "department": "Internal Audit",
        "password": "AuditorPass123!",
        "api_key": "vlt_key_auditor2_3e4f5a6b7c8d9e0f",
    },
    {
        "email": "john@bank.com",
        "full_name": "Johnathan Reed",
        "role": "employee",
        "department": "Commercial Lending",
        "password": "EmployeePass123!",
        "api_key": "vlt_key_employee_1a2b3c4d5e6f7a8b",
    },
    {
        "email": "alice@bank.com",
        "full_name": "Alice Smith",
        "role": "customer",
        "department": "Private Banking",
        "password": "CustomerPass123!",
        "api_key": "vlt_key_customer_4d5e6f7a8b9c0d1e",
    },
    {
        "email": "john.customer@bank.com",
        "full_name": "John Doe",
        "role": "customer",
        "department": "Retail Banking",
        "password": "CustomerPass123!",
        "api_key": "vlt_key_john_cust_1234",
    },
    {
        "email": "sarah.customer@bank.com",
        "full_name": "Sarah Connor",
        "role": "customer",
        "department": "Retail Banking",
        "password": "CustomerPass123!",
        "api_key": "vlt_key_sarah_cust_5678",
    },
    {
        "email": "john@company.com",
        "full_name": "John Smith",
        "role": "admin",
        "department": "Engineering",
        "password": "AdminPass123!",
        "api_key": "vlt_key_john_admin_1111",
    },
    {
        "email": "sarah@company.com",
        "full_name": "Sarah Jones",
        "role": "writer",
        "department": "Operations",
        "password": "WriterPass123!",
        "api_key": "vlt_key_sarah_writer_2222",
    },
    {
        "email": "sarah.writer@bank.com",
        "full_name": "Sarah Jones",
        "role": "writer",
        "department": "Operations",
        "password": "WriterPass123!",
        "api_key": "vlt_key_sarah_writer_alias",
    },
    {
        "email": "sarah@bank.com",
        "full_name": "Sarah Jones",
        "role": "writer",
        "department": "Operations",
        "password": "WriterPass123!",
        "api_key": "vlt_key_sarah_bank_2222",
    },
    {
        "email": "bob@company.com",
        "full_name": "Bob Davis",
        "role": "reader",
        "department": "Analytics",
        "password": "ReaderPass123!",
        "api_key": "vlt_key_bob_reader_3333",
    },
    {
        "email": "bob.reader@bank.com",
        "full_name": "Bob Davis",
        "role": "reader",
        "department": "Analytics",
        "password": "ReaderPass123!",
        "api_key": "vlt_key_bob_reader_alias",
    },
    {
        "email": "bob@bank.com",
        "full_name": "Bob Davis",
        "role": "reader",
        "department": "Analytics",
        "password": "ReaderPass123!",
        "api_key": "vlt_key_bob_bank_3333",
    },
]

ACCOUNTS = [
    (1, "ACC-1001", "Alice Smith", "Private Checking", "452-98-1123", 45250.75),
    (2, "ACC-1002", "Robert Ross", "High-Yield Savings", "219-54-8842", 24500.50),
    (3, "ACC-1003", "TechCorp Global Escrow", "Corporate Escrow", "981-12-3341", 1450000.00),
    (4, "ACC-1004", "Nexus Foundation Reserve", "Institutional Treasury", "764-88-2910", 3890250.75),
    (5, "ACC-1005", "Apex Capital Liquidity", "Treasury Liquidity", "312-76-9041", 8200400.00),
    (6, "ACC-1006", "Franklin & Partners LLC", "Commercial Operating", "554-19-4821", 412900.25),
    (7, "ACC-1007", "Grace Hopper Endowment", "Endowment Custody", "662-34-1198", 12500000.00),
    (8, "ACC-1008", "David Kim Client Trust", "Fiduciary Trust", "882-99-3401", 670150.00),
    (901, "ACC-9001", "John Doe", "Standard Checking", "111-22-3333", 15400.00),
    (902, "ACC-9002", "Sarah Connor", "Premier Savings", "999-88-7777", 98200.00),
]


def init_postgres():
    print(f"[*] Initializing PostgreSQL at {settings.POSTGRES_HOST}:{settings.POSTGRES_PORT}...")
    schema_path = BASE_DIR / "db" / "schema.sql"
    if not schema_path.exists():
        # Fallback to root directory if present
        schema_path = BASE_DIR / "schema.sql"

    if not schema_path.exists():
        print(f"[-] Error: {schema_path} not found.")
        return False

    with open(schema_path, "r", encoding="utf-8") as f:
        schema_sql = f.read()

    try:
        with psycopg.connect(settings.postgres_admin_conninfo, autocommit=True) as conn:
            with conn.cursor() as cur:
                # 1. Apply schema and triggers
                cur.execute(schema_sql)
                cur.execute("ALTER TABLE vault_audit.audit_logs DROP COLUMN IF EXISTS rows_affected;")

                # 1b. Seed Database-Backed RBAC Role Permissions
                from src.vault_db.core.rbac import DEFAULT_ROLE_PERMISSIONS
                cur.execute("DELETE FROM app_data.role_permissions;")
                for r_name, tbl_map in DEFAULT_ROLE_PERMISSIONS.items():
                    for tbl_name, actions in tbl_map.items():
                        cur.execute("""
                            INSERT INTO app_data.role_permissions (role, table_name, allowed_actions)
                            VALUES (%s, %s, %s)
                            ON CONFLICT (role, table_name) DO UPDATE SET allowed_actions = EXCLUDED.allowed_actions;
                        """, (r_name.lower(), tbl_name.lower(), sorted(list(actions))))

                # 2. Seed Users with PBKDF2 hashes and API keys
                for u in DEMO_USERS:
                    h = hash_password(u["password"])
                    cur.execute("""
                        INSERT INTO app_data.users (email, full_name, role, department, status, password_hash, api_key)
                        VALUES (%s, %s, %s, %s, 'active', %s, %s)
                        ON CONFLICT (email) DO UPDATE SET
                            full_name = EXCLUDED.full_name,
                            role = EXCLUDED.role,
                            department = EXCLUDED.department,
                            password_hash = EXCLUDED.password_hash,
                            api_key = EXCLUDED.api_key;
                    """, (u["email"], u["full_name"], u["role"], u["department"], h, u["api_key"]))

                # 3. Seed Accounts (With foreign key user_id and AES-256-GCM encrypted SSN at rest)
                name_to_email = {
                    "Alice Smith": "alice@bank.com",
                    "Robert Ross": "bob.ross@gmail.com",
                    "TechCorp Global Escrow": "carlos.m@techcorp.io",
                    "Nexus Foundation Reserve": "elena.rostova@nexus.org",
                    "Apex Capital Liquidity": "frank.miller@apex.co",
                    "Franklin & Partners LLC": "diana.prince@wayne.com",
                    "Grace Hopper Endowment": "grace.hopper@mit.edu",
                    "David Kim Client Trust": "david.invest@bank.com",
                    "Priya Patel Brokerage": "priya.patel@bank.com",
                    "John Doe": "john.customer@bank.com",
                    "Sarah Connor": "sarah.customer@bank.com",
                }

                # Ensure customer user identities exist for all accounts
                for acc in ACCOUNTS:
                    aid, acc_num, name, acc_type, raw_ssn, balance = acc
                    target_email = name_to_email.get(name)
                    if not target_email:
                        import re
                        slug = re.sub(r'[^a-z0-9]+', '.', name.lower()).strip('.')
                        target_email = f"{slug}@client.bank.com"
                        name_to_email[name] = target_email
                    cur.execute("""
                        INSERT INTO app_data.users (email, full_name, role, department, status, password_hash, api_key)
                        VALUES (%s, %s, 'customer', 'Retail Banking', 'active', %s, %s)
                        ON CONFLICT (email) DO NOTHING;
                    """, (target_email, name, hash_password("CustomerPass123!"), f"vlt_key_{acc_num.lower()}"))

                cur.execute("SELECT lower(email), id FROM app_data.users;")
                email_to_uid = {row[0]: row[1] for row in cur.fetchall()}

                for acc in ACCOUNTS:
                    aid, acc_num, name, acc_type, raw_ssn, balance = acc
                    target_email = name_to_email.get(name, "alice@bank.com").lower()
                    uid = email_to_uid.get(target_email) or email_to_uid.get("alice@bank.com")
                    enc_ssn = encrypt_field(raw_ssn)
                    cur.execute("""
                        INSERT INTO app_data.accounts (id, user_id, account_number, name, account_type, ssn, balance)
                        VALUES (%s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (id) DO UPDATE SET
                            user_id = EXCLUDED.user_id,
                            account_number = EXCLUDED.account_number,
                            name = EXCLUDED.name,
                            ssn = EXCLUDED.ssn,
                            balance = EXCLUDED.balance;
                    """, (aid, uid, acc_num, name, acc_type, enc_ssn, balance))
                cur.execute("SELECT setval(pg_get_serial_sequence('app_data.accounts', 'id'), COALESCE(max(id), 1)) FROM app_data.accounts;")

                # 4. Seed Initial Transactions
                merchants = ["Federal Reserve Wire", "SWIFT Clearinghouse", "JPMorgan Settlement", "Euroclear Settlement"]
                tx_types = ["TRANSFER", "WIRE", "DEPOSIT", "PAYROLL"]
                base_time = datetime.now(timezone.utc) - timedelta(days=7)
                for i in range(1, 25):
                    cur.execute("""
                        INSERT INTO app_data.transactions (id, account_id, transaction_type, amount, merchant, status, created_at)
                        VALUES (%s, %s, %s, %s, %s, 'completed', %s)
                        ON CONFLICT (id) DO NOTHING;
                    """, (i, random.randint(1, len(ACCOUNTS)), random.choice(tx_types), round(random.uniform(500.0, 50000.0), 2), random.choice(merchants), base_time + timedelta(hours=i * 6)))
                cur.execute("SELECT setval(pg_get_serial_sequence('app_data.transactions', 'id'), COALESCE(max(id), 1)) FROM app_data.transactions;")

        print("[+] PostgreSQL schemas, triggers, and seed data initialized successfully.")
        return True
    except Exception as e:
        print(f"[-] PostgreSQL initialization error: {e}")
        return False


def init_immudb():
    backend = getattr(settings, "STORAGE_BACKEND", "auto").lower()
    print(f"[*] Checking immutable ledger backend (mode: {backend})...")
    from src.vault_db.core.engine import VaultEngine
    try:
        vault = VaultEngine._create_immutable_vault()
        state = vault.get_ledger_state()
        print(f"[+] Cryptographic ledger active (Engine: {state.get('database', 'ledger')}, Current Tx: #{state.get('tx_id', 0)}, Root: {str(state.get('root_hash', ''))[:16]}...)")
        vault.close()
        return True
    except Exception as e:
        print(f"[-] Ledger initialization notice: {e}")
        return False


def main():
    pg_ok = init_postgres()
    immu_ok = init_immudb()
    if pg_ok and immu_ok:
        print("[+] All database components are functioning and ready.")
    else:
        print("[-] One or more components reported an error.")


if __name__ == "__main__":
    main()
