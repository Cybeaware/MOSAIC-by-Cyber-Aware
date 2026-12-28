"""Storage astratto per originali evidenza: filesystem dev o S3-compatible.

Lo storage S3 usa versioning e Server-Side Encryption; questo non equivale
all'Object Lock/WORM, che deve essere configurato e verificato sul provider.
Le credenziali AWS seguono la credential chain standard di boto3 (ruolo IAM,
web identity, environment o profile), mai hardcoded nel codice.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache
import logging
import os
from pathlib import Path
import shutil
import stat
from typing import Iterator, Protocol
from uuid import uuid4
from urllib.parse import urlparse

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError


logger = logging.getLogger(__name__)
DEFAULT_CHUNK_BYTES = 1024 * 1024


@dataclass(frozen=True)
class StoredObject:
    version_id: str | None


@dataclass(frozen=True)
class EvidenceObjectVersion:
    key: str
    version_id: str | None
    size_bytes: int
    last_modified: datetime | None
    is_delete_marker: bool = False


class EvidenceStorage(Protocol):
    def store_file(
        self,
        source: Path,
        key: str,
        *,
        content_type: str | None,
        sha256_hex: str,
    ) -> StoredObject: ...

    def exists(self, key: str, version_id: str | None = None) -> bool: ...

    def iter_object_versions(self, prefix: str) -> Iterator[EvidenceObjectVersion]: ...

    def iter_chunks(
        self,
        key: str,
        version_id: str | None = None,
        *,
        chunk_bytes: int = DEFAULT_CHUNK_BYTES,
    ) -> Iterator[bytes]: ...


def _validate_key(key: str) -> None:
    candidate = Path(key)
    if (
        not key
        or key.startswith("/")
        or "\\" in key
        or any(part in {"", ".", ".."} for part in key.split("/"))
    ):
        raise ValueError("Storage key non valido.")


class FilesystemEvidenceStorage:
    backend_name = "filesystem"

    def __init__(self, root: Path, *, read_only: bool = False):
        self.root = root.resolve()
        # Non tentare mkdir sul volume: il provider può essere montato
        # read-only dal servizio di riconciliazione.
        if self.root.exists():
            if not self.root.is_dir():
                raise RuntimeError("La root storage filesystem non è una directory.")
        elif not read_only:
            self.root.mkdir(parents=True, exist_ok=True)
        else:
            raise FileNotFoundError("La root storage non esiste; il reconciler read-only non la crea.")

    def _path(self, key: str) -> Path:
        _validate_key(key)
        candidate = (self.root / key).resolve()
        if self.root not in candidate.parents:
            raise ValueError("Storage key fuori dalla directory consentita.")
        return candidate

    def _read_path(self, key: str) -> Path:
        _validate_key(key)
        candidate = self.root
        parts = key.split("/")
        for index, part in enumerate(parts):
            candidate = candidate / part
            try:
                entry_stat = candidate.lstat()
            except FileNotFoundError:
                raise
            if stat.S_ISLNK(entry_stat.st_mode):
                raise RuntimeError("Lo storage filesystem rifiuta symlink nei percorsi delle evidenze.")
            if index < len(parts) - 1 and not stat.S_ISDIR(entry_stat.st_mode):
                raise RuntimeError("Un componente del percorso storage non è una directory.")
        if not stat.S_ISREG(entry_stat.st_mode):
            raise RuntimeError("L'oggetto storage non è un file regolare.")
        return candidate

    def store_file(
        self,
        source: Path,
        key: str,
        *,
        content_type: str | None,
        sha256_hex: str,
    ) -> StoredObject:
        target = self._path(key)
        target.parent.mkdir(parents=True, exist_ok=True)
        temporary = target.with_name(f".{target.name}.{uuid4().hex}.partial")
        try:
            with source.open("rb") as input_stream, temporary.open("xb") as output_stream:
                shutil.copyfileobj(input_stream, output_stream, length=DEFAULT_CHUNK_BYTES)
                output_stream.flush()
                os.fsync(output_stream.fileno())
            # Pubblicazione atomica senza sostituzione: os.replace() potrebbe
            # sovrascrivere un oggetto già scritto da un tentativo precedente.
            # Il link hard-link è creato solo se il nome target non esiste.
            os.link(temporary, target)
            temporary.unlink()
            if os.name == "posix":
                directory_fd = os.open(target.parent, os.O_RDONLY)
                try:
                    os.fsync(directory_fd)
                finally:
                    os.close(directory_fd)
            try:
                source.unlink(missing_ok=True)
            except Exception:
                # Il target è stato creato da questa invocazione; in caso di
                # staging non rimovibile si tenta il rollback locale, senza
                # toccare eventuali oggetti preesistenti.
                target.unlink(missing_ok=True)
                if os.name == "posix":
                    directory_fd = os.open(target.parent, os.O_RDONLY)
                    try:
                        os.fsync(directory_fd)
                    finally:
                        os.close(directory_fd)
                raise
        except Exception:
            temporary.unlink(missing_ok=True)
            raise
        return StoredObject(version_id=None)

    def exists(self, key: str, version_id: str | None = None) -> bool:
        try:
            self._read_path(key)
            return True
        except FileNotFoundError:
            return False

    def iter_object_versions(self, prefix: str) -> Iterator[EvidenceObjectVersion]:
        normalized = prefix.rstrip("/")
        _validate_key(normalized)
        directory = self.root
        for part in normalized.split("/"):
            directory = directory / part
            try:
                entry_stat = directory.lstat()
            except FileNotFoundError:
                return
            if stat.S_ISLNK(entry_stat.st_mode):
                raise RuntimeError("Lo storage filesystem contiene una directory symlink nel prefisso; inventario interrotto.")
            if not stat.S_ISDIR(entry_stat.st_mode):
                raise ValueError("Storage prefix non è una directory.")
        for current_root, dirnames, filenames in os.walk(directory, followlinks=False):
            current = Path(current_root)
            for name in list(dirnames):
                candidate = current / name
                if candidate.is_symlink():
                    raise RuntimeError("Lo storage filesystem contiene una directory symlink; inventario interrotto.")
            for name in filenames:
                candidate = current / name
                file_stat = candidate.lstat()
                if stat.S_ISLNK(file_stat.st_mode):
                    raise RuntimeError("Lo storage filesystem contiene un file symlink; inventario interrotto.")
                if not stat.S_ISREG(file_stat.st_mode):
                    raise RuntimeError("Lo storage filesystem contiene un elemento non regolare; inventario interrotto.")
                resolved = candidate.resolve(strict=True)
                if self.root not in resolved.parents:
                    raise RuntimeError("Elemento filesystem fuori dalla root storage; inventario interrotto.")
                yield EvidenceObjectVersion(
                    key=candidate.relative_to(self.root).as_posix(),
                    version_id=None,
                    size_bytes=file_stat.st_size,
                    last_modified=datetime.fromtimestamp(file_stat.st_mtime).astimezone(),
                    is_delete_marker=False,
                )

    def iter_chunks(
        self,
        key: str,
        version_id: str | None = None,
        *,
        chunk_bytes: int = DEFAULT_CHUNK_BYTES,
    ) -> Iterator[bytes]:
        path = self._read_path(key)
        before = path.lstat()
        with path.open("rb") as source:
            opened = os.fstat(source.fileno())
            if (
                not stat.S_ISREG(opened.st_mode)
                or opened.st_dev != before.st_dev
                or opened.st_ino != before.st_ino
            ):
                raise RuntimeError("Il file storage è cambiato durante l'apertura; lettura interrotta.")
            while chunk := source.read(chunk_bytes):
                yield chunk


def _validate_exact_s3_version_id(version_id: str | None) -> None:
    if version_id is not None and (
        not str(version_id).strip() or str(version_id).strip().lower() == "null"
    ):
        raise ValueError("S3 VersionId vuoto o null: specificare una versione esatta valida.")


class S3EvidenceStorage:
    backend_name = "s3"

    def __init__(
        self,
        client,
        *,
        bucket: str,
        server_side_encryption: str,
        kms_key_id: str | None = None,
        require_versioning: bool = True,
    ):
        self.client = client
        self.bucket = bucket
        self.server_side_encryption = server_side_encryption
        self.kms_key_id = kms_key_id
        self.require_versioning = require_versioning
        if self.server_side_encryption not in {"AES256", "aws:kms"}:
            raise ValueError("MOSAIC_S3_SSE deve essere AES256 oppure aws:kms.")
        if self.server_side_encryption == "aws:kms" and not self.kms_key_id:
            raise ValueError("MOSAIC_S3_KMS_KEY_ID è obbligatorio per SSE-KMS.")
        if self.require_versioning:
            self._assert_versioning_enabled()

    def _assert_versioning_enabled(self) -> None:
        try:
            status = self.client.get_bucket_versioning(Bucket=self.bucket).get("Status")
        except Exception as exc:
            raise RuntimeError(
                "Impossibile verificare il versioning del bucket S3; storage disabilitato."
            ) from exc
        if status != "Enabled":
            raise RuntimeError(
                "Il bucket S3 deve avere il versioning Enabled. "
                "Configurare il provider prima di attivare MOSAIC su S3."
            )

    def store_file(
        self,
        source: Path,
        key: str,
        *,
        content_type: str | None,
        sha256_hex: str,
    ) -> StoredObject:
        _validate_key(key)
        args: dict = {
            "Bucket": self.bucket,
            "Key": key,
            "Metadata": {"sha256": sha256_hex},
            "ServerSideEncryption": self.server_side_encryption,
        }
        if content_type:
            args["ContentType"] = content_type
        if self.kms_key_id:
            args["SSEKMSKeyId"] = self.kms_key_id
        with source.open("rb") as body:
            response = self.client.put_object(Body=body, **args)
        version_id = response.get("VersionId")
        if self.require_versioning and (
            version_id is None
            or not str(version_id).strip()
            or str(version_id).strip().lower() == "null"
        ):
            # Non registrare mai un oggetto che non possiamo puntare a una
            # versione immutabile. Il ruolo runtime non esegue delete: l'oggetto
            # viene segnalato per riconciliazione amministrativa read-only.
            logger.error(
                "Oggetto S3 non referenziabile lasciato per riconciliazione amministrativa: bucket=%s key=%s",
                self.bucket,
                key,
            )
            raise RuntimeError("Il provider S3 non ha restituito VersionId per l'oggetto.")
        normalized_version = str(version_id) if version_id else None
        try:
            source.unlink(missing_ok=True)
        except Exception:
            logger.exception(
                "Oggetto S3 %s/%s potrebbe essere orfano dopo errore staging; nessun delete viene eseguito dal ruolo API",
                self.bucket,
                key,
            )
            raise
        return StoredObject(version_id=normalized_version)

    def exists(self, key: str, version_id: str | None = None) -> bool:
        _validate_key(key)
        _validate_exact_s3_version_id(version_id)
        args = {"Bucket": self.bucket, "Key": key}
        if version_id:
            args["VersionId"] = version_id
        try:
            self.client.head_object(**args)
            return True
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
            if code in {"404", "NoSuchKey", "NotFound"} or status == 404:
                return False
            raise

    def iter_object_versions(self, prefix: str) -> Iterator[EvidenceObjectVersion]:
        if not prefix or prefix.startswith("/") or "\\" in prefix:
            raise ValueError("Storage prefix non valido.")
        normalized = prefix.rstrip("/") + "/"
        if any(part in {"", ".", ".."} for part in normalized.rstrip("/").split("/")):
            raise ValueError("Storage prefix non valido.")
        key_marker = None
        version_id_marker = None
        seen_markers: set[tuple[str | None, str | None]] = set()
        while True:
            marker_pair = (key_marker, version_id_marker)
            if marker_pair in seen_markers:
                raise RuntimeError(
                    "Il provider S3 ha restituito marker di paginazione ripetuti; inventario interrotto."
                )
            seen_markers.add(marker_pair)
            args = {
                "Bucket": self.bucket,
                "Prefix": normalized,
                "MaxKeys": 1000,
            }
            if key_marker:
                args["KeyMarker"] = key_marker
            if version_id_marker:
                args["VersionIdMarker"] = version_id_marker
            page = self.client.list_object_versions(**args)
            if not isinstance(page, dict):
                raise RuntimeError("Il provider S3 ha restituito una pagina inventario non valida.")
            versions = page.get("Versions", [])
            delete_markers = page.get("DeleteMarkers", [])
            if not isinstance(versions, list) or not isinstance(delete_markers, list):
                raise RuntimeError("Il provider S3 ha restituito collezioni inventario non valide.")

            def normalize_inventory_item(item: dict, *, is_delete_marker: bool) -> EvidenceObjectVersion:
                if not isinstance(item, dict):
                    raise RuntimeError("Il provider S3 ha restituito una voce inventario non valida.")
                item_key = item.get("Key")
                if (
                    not isinstance(item_key, str)
                    or not item_key
                    or not item_key.startswith(normalized)
                    or "\\" in item_key
                    or any(part in {"", ".", ".."} for part in item_key.split("/"))
                ):
                    raise RuntimeError(
                        "Il provider S3 ha restituito una chiave fuori dal prefisso o non valida; inventario interrotto."
                    )
                raw_version_id = item.get("VersionId")
                if raw_version_id is None or not str(raw_version_id).strip():
                    raise RuntimeError("Il provider S3 ha restituito una versione senza VersionId.")
                version_id = str(raw_version_id)
                if version_id.strip().lower() == "null":
                    raise RuntimeError(
                        "Il provider S3 ha restituito una versione null non verificabile in modo esatto."
                    )
                try:
                    size_bytes = 0 if is_delete_marker else int(item["Size"])
                except (KeyError, TypeError, ValueError) as exc:
                    raise RuntimeError("Il provider S3 ha restituito una dimensione non valida.") from exc
                if size_bytes < 0:
                    raise RuntimeError("Il provider S3 ha restituito una dimensione negativa.")
                last_modified = item.get("LastModified")
                if last_modified is not None and not isinstance(last_modified, datetime):
                    raise RuntimeError("Il provider S3 ha restituito una data di modifica non valida.")
                return EvidenceObjectVersion(
                    key=item_key,
                    version_id=version_id,
                    size_bytes=size_bytes,
                    last_modified=last_modified,
                    is_delete_marker=is_delete_marker,
                )

            for item in versions:
                yield normalize_inventory_item(item, is_delete_marker=False)
            for item in delete_markers:
                yield normalize_inventory_item(item, is_delete_marker=True)
            if not page.get("IsTruncated"):
                break
            next_key = page.get("NextKeyMarker")
            next_version = page.get("NextVersionIdMarker")
            if not next_key and not next_version:
                raise RuntimeError("Il provider S3 non ha restituito marker per la pagina successiva.")
            next_pair = (next_key, next_version)
            if next_pair in seen_markers:
                raise RuntimeError(
                    "Il provider S3 ha restituito marker di paginazione ripetuti; inventario interrotto."
                )
            key_marker, version_id_marker = next_pair

    def iter_chunks(
        self,
        key: str,
        version_id: str | None = None,
        *,
        chunk_bytes: int = DEFAULT_CHUNK_BYTES,
    ) -> Iterator[bytes]:
        _validate_key(key)
        _validate_exact_s3_version_id(version_id)
        args = {"Bucket": self.bucket, "Key": key}
        if version_id:
            args["VersionId"] = version_id
        response = self.client.get_object(**args)
        body = response["Body"]
        try:
            for chunk in body.iter_chunks(chunk_size=chunk_bytes):
                if chunk:
                    yield chunk
        finally:
            body.close()


def _normalize_aws_environment_credentials() -> None:
    access_key = os.environ.get("AWS_ACCESS_KEY_ID", "").strip()
    secret_key = os.environ.get("AWS_SECRET_ACCESS_KEY", "").strip()
    session_token = os.environ.get("AWS_SESSION_TOKEN", "").strip()

    if bool(access_key) != bool(secret_key):
        raise RuntimeError(
            "AWS_ACCESS_KEY_ID e AWS_SECRET_ACCESS_KEY devono essere configurati insieme."
        )
    if not access_key and not secret_key:
        # Variabili vuote provenienti da Compose non devono disabilitare IAM role,
        # web identity, ECS task role o il profilo AWS configurato dal provider.
        os.environ.pop("AWS_ACCESS_KEY_ID", None)
        os.environ.pop("AWS_SECRET_ACCESS_KEY", None)
        os.environ.pop("AWS_SESSION_TOKEN", None)
    elif not session_token:
        os.environ.pop("AWS_SESSION_TOKEN", None)


def _env_bool(name: str, default: bool) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    value = raw.strip().lower()
    if value in {"1", "true", "yes", "on"}:
        return True
    if value in {"0", "false", "no", "off"}:
        return False
    raise RuntimeError(f"{name} deve essere true/false.")


def create_evidence_storage(
    backend_override: str | None = None,
    *,
    read_only: bool = False,
) -> EvidenceStorage:
    backend = (
        backend_override
        or os.environ.get("MOSAIC_EVIDENCE_STORAGE_BACKEND", "filesystem")
    ).strip().lower()
    if backend in {"filesystem", "local"}:
        root = Path(
            os.environ.get(
                "MOSAIC_EVIDENCE_STORAGE_DIR",
                str(Path(__file__).resolve().parents[1] / "storage" / "evidence-v1"),
            )
        )
        return FilesystemEvidenceStorage(root, read_only=read_only)
    if backend != "s3":
        raise RuntimeError("MOSAIC_EVIDENCE_STORAGE_BACKEND non supportato.")

    bucket = os.environ.get("MOSAIC_S3_BUCKET", "").strip()
    if not bucket:
        raise RuntimeError("MOSAIC_S3_BUCKET è obbligatorio per lo storage S3.")
    endpoint_url = os.environ.get("MOSAIC_S3_ENDPOINT_URL", "").strip() or None
    if endpoint_url:
        parsed = urlparse(endpoint_url)
        environment = os.environ.get("MOSAIC_ENVIRONMENT", "development").lower()
        if parsed.scheme != "https" and environment not in {"development", "test"}:
            raise RuntimeError("Endpoint S3 deve usare HTTPS fuori da development/test.")

    server_side_encryption = os.environ.get("MOSAIC_S3_SSE", "AES256").strip()
    kms_key_id = os.environ.get("MOSAIC_S3_KMS_KEY_ID", "").strip() or None
    require_versioning = _env_bool("MOSAIC_S3_REQUIRE_VERSIONING", True)
    environment = os.environ.get("MOSAIC_ENVIRONMENT", "development").lower()
    if not require_versioning and environment not in {"development", "test"}:
        raise RuntimeError("Il versioning S3 non può essere disabilitato fuori da development/test.")
    addressing_style = os.environ.get(
        "MOSAIC_S3_ADDRESSING_STYLE",
        "path" if endpoint_url else "virtual",
    ).strip()
    if addressing_style not in {"path", "virtual", "auto"}:
        raise RuntimeError("MOSAIC_S3_ADDRESSING_STYLE non valida.")

    _normalize_aws_environment_credentials()
    client = boto3.client(
        "s3",
        endpoint_url=endpoint_url,
        region_name=os.environ.get("MOSAIC_S3_REGION", "us-east-1"),
        config=Config(
            signature_version="s3v4",
            connect_timeout=5,
            read_timeout=60,
            retries={"mode": "standard", "max_attempts": 4},
            s3={"addressing_style": addressing_style},
        ),
    )
    return S3EvidenceStorage(
        client,
        bucket=bucket,
        server_side_encryption=server_side_encryption,
        kms_key_id=kms_key_id,
        require_versioning=require_versioning,
    )


@lru_cache(maxsize=3)
def get_evidence_storage(backend_name: str | None = None) -> EvidenceStorage:
    """Restituisce il provider configurato o quello registrato sul singolo file."""
    return create_evidence_storage(backend_name)
