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
    upstream_homebrew_api_url: str = Field(
        default="https://formulae.brew.sh/api", alias="UPSTREAM_HOMEBREW_API_URL"
    )
    upstream_homebrew_bottle_url: str = Field(
        default="https://ghcr.io/v2/homebrew/core", alias="UPSTREAM_HOMEBREW_BOTTLE_URL"
    )
    homebrew_api_cache_ttl_seconds: int = Field(
        default=3600, alias="HOMEBREW_API_CACHE_TTL_SECONDS"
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
    gpg_allow_autogen: bool = Field(default=True, alias="GPG_ALLOW_AUTOGEN")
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
    trivy_required: bool = Field(default=True, alias="TRIVY_REQUIRED")
    allow_simulated_cvss: bool = Field(default=False, alias="ALLOW_SIMULATED_CVSS")
    pqc_signing_enabled: bool = Field(default=True, alias="PQC_SIGNING_ENABLED")
    bom_generation_enabled: bool = Field(default=True, alias="BOM_GENERATION_ENABLED")
    bom_scan_timeout_seconds: int = Field(default=30, alias="BOM_SCAN_TIMEOUT_SECONDS")
    oci_bom_deep_scan_enabled: bool = Field(default=True, alias="OCI_BOM_DEEP_SCAN_ENABLED")
    oci_bom_max_layer_bytes: int = Field(
        default=120 * 1024 * 1024, alias="OCI_BOM_MAX_LAYER_BYTES"
    )
    oci_bom_max_layers: int = Field(default=16, alias="OCI_BOM_MAX_LAYERS")
    max_concurrent_oci_blob_scans: int = Field(
        default=2, alias="MAX_CONCURRENT_OCI_BLOB_SCANS"
    )
    oci_blob_sync_wait_seconds: float = Field(
        default=0.0, alias="OCI_BLOB_SYNC_WAIT_SECONDS"
    )
    oci_blob_retry_after_seconds: int = Field(
        default=5, alias="OCI_BLOB_RETRY_AFTER_SECONDS"
    )
    oci_bom_target_os: str = Field(default="linux", alias="OCI_BOM_TARGET_OS")
    oci_bom_target_arch: str = Field(default="amd64", alias="OCI_BOM_TARGET_ARCH")
    virtual_repo_enabled: bool = Field(default=True, alias="VIRTUAL_REPO_ENABLED")
    cve_scanner_mode: str = Field(default="auto", alias="CVE_SCANNER_MODE")
    workspace_scan_roots: str = Field(default="", alias="WORKSPACE_SCAN_ROOTS")
    github_username: str = Field(default="jsoehner", alias="GITHUB_USERNAME")
    github_token: str = Field(default="", alias="GITHUB_TOKEN")
    warmup_concurrency: int = Field(default=4, alias="WARMUP_CONCURRENCY")
    rescan_concurrency: int = Field(default=0, alias="RESCAN_CONCURRENCY")
    rescan_item_delay_seconds: float = Field(
        default=0.0, alias="RESCAN_ITEM_DELAY_SECONDS"
    )
    cve_rescan_interval_seconds: int = Field(
        default=3600, alias="CVE_RESCAN_INTERVAL_SECONDS"
    )
    sbom_drift_scan_enabled: bool = Field(
        default=True, alias="SBOM_DRIFT_SCAN_ENABLED"
    )
    clamav_rescan_on_db_update: bool = Field(
        default=True, alias="CLAMAV_RESCAN_ON_DB_UPDATE"
    )
    clamav_rescan_max_per_sweep: int = Field(
        default=0, alias="CLAMAV_RESCAN_MAX_PER_SWEEP"
    )
    scan_report_enabled: bool = Field(
        default=True, alias="SCAN_REPORT_ENABLED"
    )
    idle_scan_report_backfill_enabled: bool = Field(
        default=True, alias="IDLE_SCAN_REPORT_BACKFILL_ENABLED"
    )
    idle_backfill_quiet_seconds: float = Field(
        default=30.0, alias="IDLE_BACKFILL_QUIET_SECONDS"
    )
    idle_backfill_poll_seconds: float = Field(
        default=15.0, alias="IDLE_BACKFILL_POLL_SECONDS"
    )
    idle_backfill_batch_size: int = Field(
        default=25, alias="IDLE_BACKFILL_BATCH_SIZE"
    )
    idle_backfill_item_delay_seconds: float = Field(
        default=0.25, alias="IDLE_BACKFILL_ITEM_DELAY_SECONDS"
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
    bus_password: str = Field(default="", alias="BUS_PASSWORD")
    bus_signing_key: str = Field(default="", alias="BUS_SIGNING_KEY")
    engine_max_concurrency: int = Field(default=2, alias="ENGINE_MAX_CONCURRENCY")
    trusted_sources: list[str] = Field(
        default=["cgr.dev", "docker.io", "ghcr.io", "quay.io"],
        alias="TRUSTED_SOURCES",
    )
    vuln_alert_webhook_url: str = Field(default="", alias="VULN_ALERT_WEBHOOK_URL")
    vuln_alert_webhook_secret: str = Field(default="", alias="VULN_ALERT_WEBHOOK_SECRET")
    vuln_alert_immediate_email: bool = Field(default=False, alias="VULN_ALERT_IMMEDIATE_EMAIL")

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
    def trusted_homebrew_dir(self) -> Path:
        return self.oss_data_root / "packages" / "trusted-homebrew"

    @property
    def trusted_homebrew_api_dir(self) -> Path:
        return self.trusted_homebrew_dir / "api"

    @property
    def trusted_homebrew_bottles_dir(self) -> Path:
        return self.trusted_homebrew_dir / "bottles"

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
