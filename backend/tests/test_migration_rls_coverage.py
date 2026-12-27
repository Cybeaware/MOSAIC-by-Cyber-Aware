"""Static security checks for tenant-scoped forensic migrations.

These checks complement, but do not replace, PostgreSQL integration tests.
"""
from pathlib import Path


MIGRATIONS_DIR = Path(__file__).resolve().parents[1] / "alembic" / "versions"

TENANT_SCOPED_APPEND_ONLY_TABLES = {
    "0031_evidence_transformations.py": {
        "table": "evidence.evidence_transformations",
        "policy": "rls_evidence_transformations_installation_scope",
        "trigger": "trg_evidence_transformations_append_only",
        "function": "evidence.reject_transformation_mutation",
    },
    "0033_evidence_storage_write_intents.py": {
        "table": "evidence.storage_write_intents",
        "policy": "rls_storage_write_intents_installation_scope",
        "trigger": "trg_storage_write_intents_append_only",
        "function": "evidence.reject_storage_write_intent_mutation",
    },
}


def test_new_forensic_tables_enforce_tenant_rls_and_append_only():
    for filename, expected in TENANT_SCOPED_APPEND_ONLY_TABLES.items():
        path = MIGRATIONS_DIR / filename
        assert path.is_file(), f"Missing migration: {filename}"
        source = path.read_text(encoding="utf-8")
        table = expected["table"]

        assert f"CREATE TABLE" in source or "op.create_table(" in source
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY" in source
        assert f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY" in source

        assert f"CREATE POLICY {expected['policy']}" in source
        policy_start = source.index(f"CREATE POLICY {expected['policy']}")
        policy_end = source.find('"""', policy_start)
        policy_sql = source[policy_start:policy_end if policy_end >= 0 else None]
        assert f"ON {table}" in policy_sql
        assert "USING (installation_id =" in policy_sql
        assert "WITH CHECK (installation_id =" in policy_sql
        assert "current_setting('mosaic.installation_id', true)" in policy_sql

        assert f"CREATE FUNCTION {expected['function']}" in source
        function_start = source.index(f"CREATE FUNCTION {expected['function']}")
        function_end = source.find('"""', function_start)
        function_sql = source[function_start:function_end if function_end >= 0 else None]
        assert "RAISE EXCEPTION" in function_sql

        assert f"CREATE TRIGGER {expected['trigger']}" in source
        trigger_start = source.index(f"CREATE TRIGGER {expected['trigger']}")
        trigger_end = source.find('"""', trigger_start)
        trigger_sql = source[trigger_start:trigger_end if trigger_end >= 0 else None]
        assert f"BEFORE UPDATE OR DELETE ON {table}" in trigger_sql
        assert f"EXECUTE FUNCTION {expected['function']}()" in trigger_sql

        # The downgrade must remove the protections before dropping the table.
        downgrade = source.split("def downgrade() -> None:", 1)
        assert len(downgrade) == 2, f"{filename} has no downgrade"
        downgrade_source = downgrade[1]
        assert expected["trigger"] in downgrade_source
        assert expected["function"] in downgrade_source
        assert expected["policy"] in downgrade_source
        assert f'op.drop_table("{table.rsplit(".", 1)[1]}", schema="evidence")' in downgrade_source
