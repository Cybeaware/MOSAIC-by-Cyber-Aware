"""Static integrity checks for the Alembic revision graph.

These checks do not require a live PostgreSQL server; the migration pipeline
must still execute upgrade/downgrade against a real database separately.
"""
import ast
from pathlib import Path


MIGRATIONS_DIR = Path(__file__).resolve().parents[1] / "alembic" / "versions"


def _literal_assignment(tree: ast.Module, name: str):
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(
            isinstance(target, ast.Name) and target.id == name
            for target in node.targets
        ):
            return ast.literal_eval(node.value)
    raise AssertionError(f"Migration is missing literal {name!r}")


def _revision_graph():
    revisions = {}
    files = sorted(MIGRATIONS_DIR.glob("*.py"))
    assert files, "No Alembic revision files found"

    for path in files:
        if path.name == "__init__.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        revision = _literal_assignment(tree, "revision")
        down_revision = _literal_assignment(tree, "down_revision")
        assert isinstance(revision, str) and revision, path.name
        assert revision not in revisions, f"Duplicate Alembic revision: {revision}"
        if isinstance(down_revision, str):
            parents = (down_revision,)
        elif down_revision is None:
            parents = ()
        elif isinstance(down_revision, tuple):
            parents = down_revision
        else:
            raise AssertionError(f"Unsupported down_revision in {path.name}")
        revisions[revision] = (parents, path.name)

    return revisions


def test_alembic_revision_graph_has_one_connected_head():
    revisions = _revision_graph()
    children = {revision: [] for revision in revisions}

    for revision, (parents, filename) in revisions.items():
        for parent in parents:
            assert parent in revisions, (
                f"{filename} references missing parent revision {parent!r}"
            )
            children[parent].append(revision)

    heads = sorted(revision for revision, descendants in children.items() if not descendants)
    assert len(heads) == 1, f"Expected one Alembic head, found: {heads}"

    # Walk every parent edge to reject cycles and disconnected revision roots.
    visiting = set()
    visited = set()

    def visit(revision):
        if revision in visiting:
            raise AssertionError(f"Alembic revision cycle detected at {revision}")
        if revision in visited:
            return
        visiting.add(revision)
        for parent in revisions[revision][0]:
            visit(parent)
        visiting.remove(revision)
        visited.add(revision)

    for revision in revisions:
        visit(revision)

    roots = [revision for revision, (parents, _) in revisions.items() if not parents]
    assert len(roots) == 1, f"Expected one Alembic root, found: {roots}"
    assert visited == set(revisions)


def test_latest_evidence_migrations_remain_in_linear_order():
    revisions = _revision_graph()
    expected = {
        "0031_evidence_transformations": "0030_entity_resolution",
        "0032_evidence_transform_execution_attestation": "0031_evidence_transformations",
        "0033_evidence_storage_write_intents": "0032_evidence_transform_execution_attestation",
        "0034_evidence_transformation_write_intent_link": "0033_evidence_storage_write_intents",
        "0035_custody_chain_unique_links": "0034_evidence_transformation_write_intent_link",
    }
    for revision, parent in expected.items():
        assert revision in revisions, f"Missing migration {revision}"
        assert revisions[revision][0] == (parent,), (
            f"{revision} must descend directly from {parent}"
        )


def test_custody_chain_migration_rejects_existing_forks_before_creating_unique_indexes():
    migration_path = MIGRATIONS_DIR / "0035_custody_chain_unique_links.py"
    source = migration_path.read_text(encoding="utf-8")
    preflight = source.index("DO $$")
    first_index = source.index('op.create_index("uq_custody_events_single_root"')
    assert preflight < first_index
    assert "HAVING COUNT(*) FILTER (WHERE previous_hash IS NULL) > 1" in source
    assert "GROUP BY evidence_id, installation_id, previous_hash" in source
    assert "GROUP BY evidence_id, installation_id, event_hash" in source
    assert "uq_custody_events_single_root" in source
    assert "uq_custody_events_single_successor" in source
    assert "uq_custody_events_event_hash" in source
    assert "def downgrade()" in source
    assert source.index('op.drop_index("uq_custody_events_event_hash"') < source.index(
        'op.drop_index("uq_custody_events_single_successor"'
    ) < source.index('op.drop_index("uq_custody_events_single_root"')
