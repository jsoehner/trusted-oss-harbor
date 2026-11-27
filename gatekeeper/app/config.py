"""Configuration settings for the Trusted OSS Gatekeeper service."""

from pathlib import Path
from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables."""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    oss_data_root: Path = Field(default=Path("/home/jsoehner/trusted-oss-data"), alias="OSS_DATA_ROOT")
    clamav_host: str = Field(default="clamav", alias="CLAMAV_HOST")
    clamav_port: int = Field(default=3310, alias="CLAMAV_PORT")
    clamav_required: bool = Field(default=True, alias="CLAMAV_REQUIRED")
    cvss_fail_threshold: float = Field(default=7.0, alias="CVSS_FAIL_THRESHOLD")
    auto_promote_clean_artifacts: bool = Field(
        default=True, alias="AUTO_PROMOTE_CLEAN_ARTIFACTS"
    )
    upstream_maven_url: str = Field(
        default="https://maven-central.storage-download.googleapis.com/maven2,https://repo.maven.apache.org/maven2,https://repo.spring.io/milestone",
        alias="UPSTREAM_MAVEN_URL",
    )
    upstream_pypi_simple_url: str = Field(
        default="https://pypi.org/simple", alias="UPSTREAM_PYPI_SIMPLE_URL"
    )
    upstream_chainguard_url: str = Field(
        default="https://cgr.dev", alias="UPSTREAM_CHAINGUARD_URL"
    )
    seed_catalog_path: Path = Field(
        default=Path(__file__).resolve().parents[2]
        / "config"
        / "catalog"
        / "trusted-seed-catalog.json",
        alias="SEED_CATALOG_PATH",
    )
    gnupghome: Path = Field(
        default=Path("/home/jsoehner/trusted-oss-data/keys/gnupg"), alias="GNUPGHOME"
    )
    gpg_key_name: str = Field(
        default="Trusted OSS Supply Chain Authority", alias="GPG_KEY_NAME"
    )
    gpg_key_email: str = Field(
        default="oss-signing@the-techy.com", alias="GPG_KEY_EMAIL"
    )
    gpg_key_id: str = Field(default="", alias="GPG_KEY_ID")
    gpg_passphrase: str = Field(default="", alias="GPG_PASSPHRASE")
    cosign_private_key_path: Path = Field(
        default=Path("/home/jsoehner/trusted-oss-data/keys/cosign/cosign.key"),
        alias="COSIGN_PRIVATE_KEY_PATH",
    )
    cosign_public_key_path: Path = Field(
        default=Path("/home/jsoehner/trusted-oss-data/keys/cosign/cosign.pub"),
        alias="COSIGN_PUBLIC_KEY_PATH",
    )
    gatekeeper_admin_token: str = Field(
        default="", alias="GATEKEEPER_ADMIN_TOKEN"
    )
    provenance_hmac_key: str = Field(default="", alias="PROVENANCE_HMAC_KEY")
    max_artifact_bytes: int = Field(
        default=250 * 1024 * 1024, alias="MAX_ARTIFACT_BYTES"
    )
    trivy_required: bool = Field(default=False, alias="TRIVY_REQUIRED")
    allow_simulated_cvss: bool = Field(default=False, alias="ALLOW_SIMULATED_CVSS")
    pqc_signing_enabled: bool = Field(default=True, alias="PQC_SIGNING_ENABLED")
    bom_generation_enabled: bool = Field(default=True, alias="BOM_GENERATION_ENABLED")
    bom_scan_timeout_seconds: int = Field(default=30, alias="BOM_SCAN_TIMEOUT_SECONDS")
    oci_bom_deep_scan_enabled: bool = Field(default=True, alias="OCI_BOM_DEEP_SCAN_ENABLED")
    oci_bom_max_layer_bytes: int = Field(
        default=120 * 1024 * 1024, alias="OCI_BOM_MAX_LAYER_BYTES"
    )
    oci_bom_max_layers: int = Field(default=16, alias="OCI_BOM_MAX_LAYERS")
    oci_bom_target_os: str = Field(default="linux", alias="OCI_BOM_TARGET_OS")
    oci_bom_target_arch: str = Field(default="amd64", alias="OCI_BOM_TARGET_ARCH")
    virtual_repo_enabled: bool = Field(default=True, alias="VIRTUAL_REPO_ENABLED")
    cve_scanner_mode: str = Field(default="auto", alias="CVE_SCANNER_MODE")
    workspace_scan_roots: str = Field(default="", alias="WORKSPACE_SCAN_ROOTS")
    github_username: str = Field(default="jsoehner", alias="GITHUB_USERNAME")
    github_token: str = Field(default="", alias="GITHUB_TOKEN")
    warmup_concurrency: int = Field(default=4, alias="WARMUP_CONCURRENCY")
    cve_rescan_interval_seconds: int = Field(
        default=3600, alias="CVE_RESCAN_INTERVAL_SECONDS"
    )
    gc_retention_versions: int = Field(
        default=0, alias="GC_RETENTION_VERSIONS"
    )
    gc_max_unused_days: int = Field(
        default=90, alias="GC_MAX_UNUSED_DAYS"
    )
    gc_warn_unused_days: int = Field(
        default=75, alias="GC_WARN_UNUSED_DAYS"
    )
    gatekeeper_role: str = Field(default="all", alias="GATEKEEPER_ROLE")
    bus_url: str = Field(default="", alias="BUS_URL")
    bus_sentinel_hosts: str = Field(default="", alias="BUS_SENTINEL_HOSTS")
    bus_sentinel_master: str = Field(default="mymaster", alias="BUS_SENTINEL_MASTER")
    bus_password: str = Field(default="", alias="BUS_PASSWORD")
    bus_stream_maxlen: int = Field(default=10000, alias="BUS_STREAM_MAXLEN")
    bus_claim_idle_ms: int = Field(default=300000, alias="BUS_CLAIM_IDLE_MS")
    bus_max_retries: int = Field(default=3, alias="BUS_MAX_RETRIES")
    engine_max_concurrency: int = Field(default=2, alias="ENGINE_MAX_CONCURRENCY")
    trusted_sources: list[str] = Field(
        default=["cgr.dev", "docker.io", "ghcr.io", "quay.io"],
        alias="TRUSTED_SOURCES",
    )
    vuln_alert_webhook_url: str = Field(default="", alias="VULN_ALERT_WEBHOOK_URL")
    vuln_alert_webhook_secret: str = Field(default="", alias="VULN_ALERT_WEBHOOK_SECRET")
    vuln_alert_immediate_email: bool = Field(default=False, alias="VULN_ALERT_IMMEDIATE_EMAIL")

    # Kubernetes Topology (populated via Downward API)
    topology_region: str = Field(default="local", alias="TOPOLOGY_REGION")
    topology_zone: str = Field(default="local-a", alias="TOPOLOGY_ZONE")
    pod_name: str = Field(default="", alias="POD_NAME")
    node_name: str = Field(default="", alias="NODE_NAME")

    # Microservice Delegation & Zero-Trust Internal Authentication
    scanner_service_url: str = Field(default="", alias="SCANNER_SERVICE_URL")
    signer_service_url: str = Field(default="", alias="SIGNER_SERVICE_URL")
    internal_service_token: str = Field(default="", alias="INTERNAL_SERVICE_TOKEN")
    internal_service_timeout_seconds: float = Field(
        default=120.0, alias="INTERNAL_SERVICE_TIMEOUT_SECONDS"
    )

    # HA Leader Election, Graceful Drain, & Ephemeral Keyring
    scheduler_enabled: bool | None = Field(default=None, alias="SCHEDULER_ENABLED")
    leader_lease_ttl_seconds: int = Field(default=60, alias="LEADER_LEASE_TTL_SECONDS")
    shutdown_drain_seconds: float = Field(default=0.0, alias="SHUTDOWN_DRAIN_SECONDS")
    worker_health_port: int = Field(default=0, alias="WORKER_HEALTH_PORT")
    gnupg_ephemeral_copy: bool = Field(default=False, alias="GNUPG_EPHEMERAL_COPY")

    # Pluggable Object Storage (Multi-AZ / Multi-Region Active-Active)
    storage_backend: str = Field(default="filesystem", alias="STORAGE_BACKEND")
    s3_endpoint_url: str = Field(default="", alias="S3_ENDPOINT_URL")
    s3_bucket: str = Field(default="", alias="S3_BUCKET")
    s3_region: str = Field(default="us-east-1", alias="S3_REGION")
    s3_prefix: str = Field(default="trusted-oss", alias="S3_PREFIX")
    s3_access_key_id: str = Field(default="", alias="S3_ACCESS_KEY_ID")
    s3_secret_access_key: str = Field(default="", alias="S3_SECRET_ACCESS_KEY")
    s3_use_path_style: bool = Field(default=True, alias="S3_USE_PATH_STYLE")

    @property
    def effective_scheduler_enabled(self) -> bool:
        """Determine whether this process should run background scheduler loops."""
        if self.scheduler_enabled is not None:
            return self.scheduler_enabled
        return self.gatekeeper_role.lower() in {"all", "engine", "scheduler"}

    @property
    def is_proxy_role(self) -> bool:
        """Return True when serving HTTP traffic without inline background worker loops."""
        return self.gatekeeper_role.lower() in {"frontend", "proxy"}

    @model_validator(mode="after")
    def resolve_dynamic_paths(self) -> "Settings":
        """Dynamically re-anchor default child paths if oss_data_root was customized."""
        default_root = Path("/home/jsoehner/trusted-oss-data")
        if self.oss_data_root != default_root:
            if self.gnupghome == default_root / "keys" / "gnupg":
                self.gnupghome = self.oss_data_root / "keys" / "gnupg"
            if self.cosign_private_key_path == default_root / "keys" / "cosign" / "cosign.key":
                self.cosign_private_key_path = self.oss_data_root / "keys" / "cosign" / "cosign.key"
            if self.cosign_public_key_path == default_root / "keys" / "cosign" / "cosign.pub":
                self.cosign_public_key_path = self.oss_data_root / "keys" / "cosign" / "cosign.pub"

        if not self.seed_catalog_path.is_file():
            for candidate in (
                Path("/app/config/catalog/trusted-seed-catalog.json"),
                Path("/config/catalog/trusted-seed-catalog.json"),
                Path(__file__).resolve().parents[1] / "config" / "catalog" / "trusted-seed-catalog.json",
                Path(__file__).resolve().parents[2] / "config" / "catalog" / "trusted-seed-catalog.json",
            ):
                if candidate.is_file():
                    self.seed_catalog_path = candidate
                    break
        return self

    @property
    def quarantine_dir(self) -> Path:
        return self.oss_data_root / "packages" / "quarantine"

    @property
    def trusted_maven_dir(self) -> Path:
        return self.oss_data_root / "packages" / "trusted-maven"

    @property
    def trusted_pypi_dir(self) -> Path:
        return self.oss_data_root / "packages" / "trusted-pypi"

    @property
    def harbor_oci_cache_dir(self) -> Path:
        return self.oss_data_root / "harbor" / "registry" / "chainguard-cache"

    @property
    def public_keys_dir(self) -> Path:
        return self.oss_data_root / "keys" / "public"

    @property
    def mldsa_keys_dir(self) -> Path:
        return self.oss_data_root / "keys" / "mldsa"

    @property
    def mldsa_private_key_path(self) -> Path:
        return self.mldsa_keys_dir / "trusted-oss-mldsa65.key"

    @property
    def mldsa_public_key_path(self) -> Path:
        return self.public_keys_dir / "trusted-oss-mldsa65.pub"

    @property
    def provenance_log_path(self) -> Path:
        return self.oss_data_root / "audit" / "provenance.jsonl"

    @property
    def activity_log_path(self) -> Path:
        return self.oss_data_root / "audit" / "activity.jsonl"
