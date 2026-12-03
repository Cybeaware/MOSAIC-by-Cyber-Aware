from uuid import uuid4

from app.modules.compatibility import WorkerProfile, assess_worker_compatibility
from app.modules.manifest import ModuleManifest
from test_module_manifest import valid_manifest


def test_compatible_worker_can_be_assigned():
    installation = uuid4()
    manifest = ModuleManifest.model_validate(valid_manifest())
    worker = WorkerProfile(
        worker_id=uuid4(),
        installation_id=installation,
        version="1.0.0",
        region="eu",
        status="online",
        capabilities=frozenset({"python"}),
        cpu_capacity=4,
        memory_capacity_mb=2048,
    )
    result = assess_worker_compatibility(worker, installation, "eu", "internal", manifest)
    assert result.allowed
    assert result.reasons == ()


def test_wrong_installation_or_classification_is_rejected():
    installation = uuid4()
    manifest = ModuleManifest.model_validate(valid_manifest(max_classification="internal"))
    worker = WorkerProfile(
        worker_id=uuid4(),
        installation_id=uuid4(),
        version="1.0.0",
        region="eu",
        status="online",
        capabilities=frozenset({"python"}),
        cpu_capacity=4,
        memory_capacity_mb=2048,
    )
    result = assess_worker_compatibility(worker, installation, "eu", "highly_confidential", manifest)
    assert not result.allowed
    assert "worker di un'altra installazione" in result.reasons
    assert "classificazione del job oltre il massimo consentito dal modulo" in result.reasons
