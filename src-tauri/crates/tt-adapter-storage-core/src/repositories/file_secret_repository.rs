use async_trait::async_trait;
use serde::de::{self, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::collections::HashSet;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::fs;
use tokio::sync::Mutex;

use crate::file_system::write_json_file;
use tt_domain::errors::DomainError;
use tt_domain::models::secret::{SecretEntry, SecretKeys, Secrets};
use tt_ports::repositories::secret_repository::SecretRepository;

pub struct FileSecretRepository {
    secrets_file: PathBuf,
    io_lock: Arc<Mutex<()>>,
    cache: Arc<Mutex<Option<Secrets>>>,
}

impl FileSecretRepository {
    pub fn new(secrets_file: PathBuf) -> Self {
        tracing::debug!(
            "Secret repository initialized with secrets file: {:?}",
            secrets_file
        );

        Self {
            secrets_file,
            io_lock: Arc::new(Mutex::new(())),
            cache: Arc::new(Mutex::new(None)),
        }
    }

    async fn ensure_file_exists_locked(&self) -> Result<(), DomainError> {
        let exists = fs::try_exists(&self.secrets_file).await.map_err(|e| {
            tracing::error!("Failed to inspect secrets file existence: {}", e);
            DomainError::InternalError(format!("Failed to check secrets file: {}", e))
        })?;
        if !exists {
            tracing::info!("Creating secrets file: {:?}", self.secrets_file);

            if let Some(parent) = self.secrets_file.parent()
                && !fs::try_exists(parent).await.map_err(|e| {
                    DomainError::InternalError(format!("Failed to check secrets directory: {}", e))
                })?
            {
                fs::create_dir_all(parent).await.map_err(|e| {
                    tracing::error!("Failed to create parent directory for secrets file: {}", e);
                    DomainError::InternalError(format!("Failed to create directory: {}", e))
                })?;
            }

            let empty_secrets = Secrets::new();
            write_json_file(&self.secrets_file, &empty_secrets).await?;
        }

        Ok(())
    }

    /// Reads and strictly validates `secrets.json` from disk (must be called while holding `io_lock`).
    async fn load_from_disk_locked(&self) -> Result<Secrets, DomainError> {
        self.ensure_file_exists_locked().await?;

        let raw_bytes = fs::read(&self.secrets_file).await.map_err(|e| {
            tracing::error!(
                target: tt_contracts::observability::USER_VISIBLE_ERROR,
                "Failed to read secrets file (refusing to fall back to empty secrets): {}",
                e
            );
            DomainError::InternalError(format!("Failed to read secrets file: {}", e))
        })?;

        let (secrets, migrated) = Self::parse_strict_bytes(&raw_bytes).map_err(|e| {
            tracing::error!(
                target: tt_contracts::observability::USER_VISIBLE_ERROR,
                "Secrets file schema validation failed (refusing to overwrite): {}",
                e
            );
            e
        })?;

        if migrated {
            write_json_file(&self.secrets_file, &secrets).await?;
        }

        let mut cache = self.cache.lock().await;
        *cache = Some(secrets.clone());

        Ok(secrets)
    }

    fn validate_outgoing_secrets(secrets: &Secrets) -> Result<(), DomainError> {
        for (key, entries) in &secrets.secrets {
            if key == SecretKeys::MIGRATED {
                return Err(DomainError::InvalidData(format!(
                    "Refusing to write reserved metadata key '{}' as a secret entry",
                    SecretKeys::MIGRATED
                )));
            }
            for (idx, entry) in entries.iter().enumerate() {
                if entry.id.trim().is_empty() {
                    return Err(DomainError::InvalidData(format!(
                        "Refusing to write blank secret id at '{key}[{idx}]'"
                    )));
                }
            }
        }
        Ok(())
    }

    fn ensure_not_reserved_key(key: &str) -> Result<(), DomainError> {
        if key == SecretKeys::MIGRATED {
            return Err(DomainError::InvalidData(format!(
                "Cannot modify reserved secrets.json metadata key '{}'",
                SecretKeys::MIGRATED
            )));
        }
        Ok(())
    }

    async fn save_locked(&self, secrets: &Secrets) -> Result<(), DomainError> {
        Self::validate_outgoing_secrets(secrets)?;

        // Validate existing disk file before replacing so direct `save()` cannot silently
        // clobber a corrupted `secrets.json`.
        let exists = fs::try_exists(&self.secrets_file).await.map_err(|e| {
            DomainError::InternalError(format!("Failed to check secrets file: {}", e))
        })?;
        if exists {
            let raw_bytes = fs::read(&self.secrets_file).await.map_err(|e| {
                DomainError::InternalError(format!("Failed to read secrets file: {}", e))
            })?;
            let _ = Self::parse_strict_bytes(&raw_bytes)?;
        } else {
            self.ensure_file_exists_locked().await?;
        }

        write_json_file(&self.secrets_file, secrets).await?;

        let mut cache = self.cache.lock().await;
        *cache = Some(secrets.clone());

        Ok(())
    }
}

#[async_trait]
impl SecretRepository for FileSecretRepository {
    async fn save(&self, secrets: &Secrets) -> Result<(), DomainError> {
        let _io_guard = self.io_lock.lock().await;
        self.save_locked(secrets).await
    }

    async fn load(&self) -> Result<Secrets, DomainError> {
        {
            let cache = self.cache.lock().await;
            if let Some(secrets) = cache.clone() {
                return Ok(secrets);
            }
        }

        let _io_guard = self.io_lock.lock().await;
        {
            let cache = self.cache.lock().await;
            if let Some(secrets) = cache.clone() {
                return Ok(secrets);
            }
        }
        self.load_from_disk_locked().await
    }

    async fn clear_cache(&self) -> Result<(), DomainError> {
        let mut cache = self.cache.lock().await;
        *cache = None;
        Ok(())
    }

    async fn write_secret(
        &self,
        key: &str,
        value: &str,
        label: &str,
    ) -> Result<String, DomainError> {
        Self::ensure_not_reserved_key(key)?;
        let _io_guard = self.io_lock.lock().await;
        let mut secrets = self.load_from_disk_locked().await?;
        let id = secrets.write_secret(key.to_string(), value.to_string(), label.to_string());
        Self::validate_outgoing_secrets(&secrets)?;
        write_json_file(&self.secrets_file, &secrets).await?;
        *self.cache.lock().await = Some(secrets);
        Ok(id)
    }

    async fn read_secret(
        &self,
        key: &str,
        id: Option<&str>,
    ) -> Result<Option<String>, DomainError> {
        let secrets = self.load().await?;
        Ok(secrets.read_secret(key, id))
    }

    async fn delete_secret(&self, key: &str, id: Option<&str>) -> Result<(), DomainError> {
        Self::ensure_not_reserved_key(key)?;
        let _io_guard = self.io_lock.lock().await;
        let mut secrets = self.load_from_disk_locked().await?;
        if secrets.delete_secret(key, id) {
            write_json_file(&self.secrets_file, &secrets).await?;
            *self.cache.lock().await = Some(secrets);
        }
        Ok(())
    }

    async fn rotate_secret(&self, key: &str, id: &str) -> Result<(), DomainError> {
        Self::ensure_not_reserved_key(key)?;
        let _io_guard = self.io_lock.lock().await;
        let mut secrets = self.load_from_disk_locked().await?;
        if secrets.rotate_secret(key, id) {
            write_json_file(&self.secrets_file, &secrets).await?;
            *self.cache.lock().await = Some(secrets);
        }
        Ok(())
    }

    async fn rename_secret(&self, key: &str, id: &str, label: &str) -> Result<(), DomainError> {
        Self::ensure_not_reserved_key(key)?;
        let _io_guard = self.io_lock.lock().await;
        let mut secrets = self.load_from_disk_locked().await?;
        if secrets.rename_secret(key, id, label.to_string()) {
            write_json_file(&self.secrets_file, &secrets).await?;
            *self.cache.lock().await = Some(secrets);
        }
        Ok(())
    }
}

struct StrictSecretsRoot(Vec<(String, Value)>);

impl<'de> Deserialize<'de> for StrictSecretsRoot {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RootVisitor;

        impl<'de> Visitor<'de> for RootVisitor {
            type Value = StrictSecretsRoot;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON object with unique keys")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut seen = HashSet::new();
                let mut entries = Vec::new();
                while let Some((key, value)) = map.next_entry::<String, Value>()? {
                    if !seen.insert(key.clone()) {
                        return Err(de::Error::custom(format!(
                            "duplicate top-level key '{key}' in secrets.json"
                        )));
                    }
                    entries.push((key, value));
                }
                Ok(StrictSecretsRoot(entries))
            }
        }

        deserializer.deserialize_map(RootVisitor)
    }
}

impl FileSecretRepository {
    fn parse_strict_bytes(bytes: &[u8]) -> Result<(Secrets, bool), DomainError> {
        let root: StrictSecretsRoot = serde_json::from_slice(bytes)
            .map_err(|e| DomainError::InvalidData(format!("Invalid secrets.json format: {e}")))?;
        Self::deserialize_compat(root.0)
    }

    fn deserialize_compat(entries: Vec<(String, Value)>) -> Result<(Secrets, bool), DomainError> {
        let mut secrets = Secrets::new();
        let mut migrated = false;

        for (key, value) in entries {
            if key == SecretKeys::MIGRATED {
                if !value.is_boolean() {
                    return Err(DomainError::InvalidData(format!(
                        "Invalid secrets.json format: '{}' must be a boolean",
                        SecretKeys::MIGRATED
                    )));
                }
                continue;
            }

            match value {
                Value::Array(array) => {
                    let mut normalized = Vec::with_capacity(array.len());
                    for (idx, item) in array.into_iter().enumerate() {
                        let entry = serde_json::from_value::<SecretEntry>(item).map_err(|_| {
                            DomainError::InvalidData(format!(
                                "Invalid secrets.json format: malformed entry at '{key}[{idx}]'"
                            ))
                        })?;
                        if entry.id.trim().is_empty() {
                            return Err(DomainError::InvalidData(format!(
                                "Invalid secrets.json format: blank secret id at '{key}[{idx}]'"
                            )));
                        }
                        normalized.push(entry);
                    }

                    if !normalized.is_empty() {
                        Secrets::normalize_entries(&mut normalized);
                        secrets.secrets.insert(key, normalized);
                    }
                }
                Value::String(legacy) => {
                    if !legacy.trim().is_empty() {
                        secrets.write_secret(key.clone(), legacy, key);
                        migrated = true;
                    }
                }
                _ => {
                    return Err(DomainError::InvalidData(format!(
                        "Invalid secrets.json format: unexpected value type under key '{key}'"
                    )));
                }
            }
        }

        Ok((secrets, migrated))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn corrupt_secrets_file_fails_fast_without_overwriting_disk() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("secrets.json");
        let original = b"{ invalid json";
        fs::write(&path, original).await.expect("write corrupt");

        let repo = FileSecretRepository::new(path.clone());
        assert!(repo.load().await.is_err());
        assert!(
            repo.write_secret("api_key_openai", "sk-new", "k")
                .await
                .is_err()
        );
        assert!(repo.save(&Secrets::new()).await.is_err());

        let after = fs::read(&path).await.expect("read after");
        assert_eq!(
            after, original,
            "corrupt secrets.json must never be overwritten"
        );
    }

    #[tokio::test]
    async fn duplicate_keys_blank_ids_and_post_cache_corruption_fail_fast() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("secrets.json");

        // Non-object root
        fs::write(&path, b"[\"not-an-object\"]")
            .await
            .expect("write array");
        let repo = FileSecretRepository::new(path.clone());
        assert!(repo.load().await.is_err());

        // Duplicate top-level key
        let dup = br#"{"api_key_openai":"sk-1","api_key_openai":"sk-2"}"#;
        fs::write(&path, dup).await.expect("write dup");
        assert!(
            FileSecretRepository::new(path.clone())
                .load()
                .await
                .is_err()
        );

        // Blank secret entry id
        let blank_id =
            br#"{"api_key_openai":[{"id":"  ","value":"sk-ok","label":"ok","active":true}]}"#;
        fs::write(&path, blank_id).await.expect("write blank id");
        assert!(
            FileSecretRepository::new(path.clone())
                .load()
                .await
                .is_err()
        );

        // Malformed entry
        let malformed = br#"{"api_key_openai":[{"id":"1","value":"sk-ok","label":"ok","active":true},{"bad":123}]}"#;
        fs::write(&path, malformed).await.expect("write malformed");
        assert!(
            FileSecretRepository::new(path.clone())
                .load()
                .await
                .is_err()
        );
        assert_eq!(fs::read(&path).await.expect("read"), malformed);

        // Non-boolean _migrated
        let bad_migrated = br#"{"_migrated":"yes","api_key_openai":[]}"#;
        fs::write(&path, bad_migrated)
            .await
            .expect("write bad migrated");
        assert!(
            FileSecretRepository::new(path.clone())
                .load()
                .await
                .is_err()
        );

        // Warm cache followed by on-disk corruption must NOT overwrite corrupted disk on write_secret
        fs::write(&path, b"{}").await.expect("write valid empty");
        let warm_repo = FileSecretRepository::new(path.clone());
        warm_repo.load().await.expect("warm cache");
        let corrupted_later = b"{ corrupted after cache warm";
        fs::write(&path, corrupted_later)
            .await
            .expect("corrupt disk");
        assert!(
            warm_repo
                .write_secret("api_key_openai", "sk-new", "k")
                .await
                .is_err()
        );
        assert_eq!(fs::read(&path).await.expect("read"), corrupted_later);

        // Writer must reject reserved `_migrated` key and direct save with blank entry ids
        fs::write(&path, b"{}").await.expect("reset valid");
        let strict_repo = FileSecretRepository::new(path.clone());
        assert!(
            strict_repo
                .write_secret(SecretKeys::MIGRATED, "bad", "bad")
                .await
                .is_err()
        );
        let mut bad_snapshot = Secrets::new();
        bad_snapshot.secrets.insert(
            "api_key_openai".to_string(),
            vec![SecretEntry {
                id: "   ".to_string(),
                value: "sk-1".to_string(),
                label: "k".to_string(),
                active: true,
            }],
        );
        assert!(strict_repo.save(&bad_snapshot).await.is_err());
        assert_eq!(fs::read(&path).await.expect("read"), b"{}");
    }

    #[tokio::test]
    async fn valid_legacy_and_v2_secrets_migrate_cleanly() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("secrets.json");
        fs::write(
            &path,
            br#"{"_migrated":true,"api_key_openai":"example","api_key_claude":""}"#,
        )
        .await
        .expect("write legacy");

        let repo = FileSecretRepository::new(path);
        let loaded = repo.load().await.expect("load legacy");
        assert_eq!(
            loaded.read_secret("api_key_openai", None).as_deref(),
            Some("example")
        );
        assert_eq!(loaded.read_secret("api_key_claude", None), None);
    }
}
