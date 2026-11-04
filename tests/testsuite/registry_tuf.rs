//! Tests for `-Ztuf`: sparse registries whose `config.json` is signed with
//! keys distributed through a TUF repository.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::PathBuf;

use crate::prelude::*;
use cargo_test_support::registry::{Package, RegistryBuilder, TestRegistry, registry_path};
use cargo_test_support::{Project, paths, project, str};
use cargo_util::registry::make_dep_path;
use merkle_store::{ContentHash, MerkleStore, SizedHash, TreeParameters, TreeReader, TreeWriter};
use serde_json::{Value, json};
use tuffet::crypto::{HashAlgorithm, PrivateKey, Signer};
use tuffet::metadata::{
    KeyId, MetaFile, Metadata, Role, RoleType, Root, Signature, SignatureScheme, Snapshot,
    TargetFile, Targets, Timestamp,
};
use tuffet::pouf::{Json, Pouf};

/// Where the merkle tree's objects are served, below the registry URL.
struct MerkleDir(PathBuf);

impl MerkleDir {
    fn path(&self, hash: &ContentHash, is_data: bool) -> PathBuf {
        let kind = if is_data { "data" } else { "tree" };
        self.0.join(kind).join(hash.to_string())
    }
}

impl TreeReader for MerkleDir {
    type Error = io::Error;

    async fn read(
        &self,
        hash: &ContentHash,
        _size_limit: usize,
        is_data: bool,
    ) -> io::Result<Option<Vec<u8>>> {
        Ok(fs::read(self.path(hash, is_data)).ok())
    }
}

impl TreeWriter for MerkleDir {
    async fn write(&self, hash: &ContentHash, data: Vec<u8>, is_data: bool) -> io::Result<()> {
        let path = self.path(hash, is_data);
        fs::create_dir_all(path.parent().unwrap())?;
        fs::write(path, data)
    }

    async fn delete(&self, hash: &ContentHash, is_data: bool) -> io::Result<()> {
        let _ = fs::remove_file(self.path(hash, is_data));
        Ok(())
    }
}

fn sign_metadata<T: Role>(payload: T, key: &PrivateKey) -> Vec<u8> {
    let mut metadata = Metadata::<T>::new(payload).unwrap();
    metadata.sign(key).unwrap();
    metadata.to_bytes().unwrap()
}

fn days_from_now(days: i64) -> tuffet::jiff::Timestamp {
    tuffet::jiff::Timestamp::now() + tuffet::jiff::SignedDuration::from_hours(24 * days)
}

/// A sparse registry that serves `bar v0.0.1` only through a merkle tree,
/// with a TUF repository distributing the key that signs `config.json`.
struct TufRegistry {
    _server: TestRegistry,
    /// The registry directory, served at the registry URL.
    dir: PathBuf,
    dl: String,
    /// The merkle tree serving the index files.
    store: MerkleStore<MerkleDir>,
    merkle_root: SizedHash,
    tuf_key: PrivateKey,
    online_key: (KeyId, PrivateKey),
    /// Version of the latest targets, snapshot and timestamp metadata.
    tuf_version: u64,
}

impl TufRegistry {
    /// Sets up the registry with a `config.json` signed at version 1.
    fn new() -> TufRegistry {
        let server = RegistryBuilder::new().http_index().build();
        Package::new("bar", "0.0.1").publish();
        let dir = registry_path();
        let config: Value =
            serde_json::from_slice(&fs::read(dir.join("config.json")).unwrap()).unwrap();
        let dl = config["dl"].as_str().unwrap().to_owned();

        let store = MerkleStore::new(
            MerkleDir(dir.join("merkle")),
            4,
            TreeParameters {
                depth: 1,
                breadth: 4,
            },
        );
        let merkle_root = move_to_tree(&store, &dir, "bar");

        let mut registry = TufRegistry {
            _server: server,
            dir,
            dl,
            store,
            merkle_root,
            tuf_key: PrivateKey::generate(&SignatureScheme::Ed25519).unwrap(),
            online_key: (
                KeyId::new("online-a"),
                PrivateKey::generate(&SignatureScheme::Ed25519).unwrap(),
            ),
            tuf_version: 0,
        };
        registry.publish_keys();
        registry.write_config(&registry.signed_config(1));
        registry
    }

    /// Publishes `name` at `vers` into the merkle tree. Call
    /// [`TufRegistry::write_config`] to serve the new root.
    fn publish(&mut self, name: &str, vers: &str) {
        let path = self.dir.join(make_dep_path(name, false));
        // Put back the versions in the tree, so that `publish` appends to them.
        if let Some(data) = futures::executor::block_on(self.store.get_file(name)).unwrap() {
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, data).unwrap();
        }
        Package::new(name, vers).publish();
        self.merkle_root = move_to_tree(&self.store, &self.dir, name);
    }

    /// A `config.json` whose signed part has `version`, signed with the
    /// current online key.
    fn signed_config(&self, version: u64) -> Value {
        self.signed_config_with(version, |_| {})
    }

    /// Like [`TufRegistry::signed_config`], with `edit` applied to the
    /// payload before signing.
    fn signed_config_with(&self, version: u64, edit: impl FnOnce(&mut Value)) -> Value {
        let mut payload = json!({
            "_type": "cargo-registry",
            "version": version,
            "expires": days_from_now(30).to_string(),
            "data": {
                "merkle": { "sha256": self.merkle_root.to_string() },
                "dl": self.dl,
            },
        });
        edit(&mut payload);
        let (keyid, key) = &self.online_key;
        let sig = key.sign(&Json::canonicalize(&payload).unwrap()).unwrap();
        let signatures = [Signature::new(keyid.clone(), sig)];
        let envelope = Json::encode(&payload, &signatures, &Default::default()).unwrap();
        let mut config: Value = serde_json::from_slice(&envelope).unwrap();
        // The unsigned fields that older versions of Cargo use.
        config["dl"] = self.dl.clone().into();
        config
    }

    fn write_config(&self, config: &Value) {
        let data = serde_json::to_vec_pretty(config).unwrap();
        fs::write(self.dir.join("config.json"), data).unwrap();
    }

    /// Replaces the online key, and publishes the new key through TUF.
    fn rotate_online_key(&mut self, keyid: &str) {
        self.online_key = (
            KeyId::new(keyid),
            PrivateKey::generate(&SignatureScheme::Ed25519).unwrap(),
        );
        self.publish_keys();
    }

    /// Publishes the online key as the `crates/trusted-keys.json` target, in
    /// new versions of the targets, snapshot and timestamp metadata. The
    /// first call also publishes the root metadata.
    fn publish_keys(&mut self) {
        self.tuf_version += 1;
        let version = self.tuf_version;
        let expires = days_from_now(365);
        let metadata_dir = self.dir.join("tuf/metadata");
        let targets_dir = self.dir.join("tuf/targets/crates");
        fs::create_dir_all(&metadata_dir).unwrap();
        fs::create_dir_all(&targets_dir).unwrap();

        if version == 1 {
            let mut root = Root::new(expires);
            root.consistent_snapshot = Some(false);
            let public = self.tuf_key.public_key();
            let keyid = Json::key_id(public).unwrap();
            for role in [
                RoleType::Root,
                RoleType::Timestamp,
                RoleType::Snapshot,
                RoleType::Targets,
            ] {
                root.add_key(role, keyid.clone(), public.clone());
                root.roles.get_mut(role).threshold = 1;
            }
            let root = sign_metadata(root, &self.tuf_key);
            fs::write(metadata_dir.join("1.root.json"), &root).unwrap();
            fs::write(metadata_dir.join("root.json"), &root).unwrap();
        }

        let (keyid, key) = &self.online_key;
        let keys = json!({ "keys": { keyid.to_string(): key.public_key() }, "threshold": 1 });
        let keys = serde_json::to_vec(&keys).unwrap();
        fs::write(targets_dir.join("trusted-keys.json"), &keys).unwrap();

        let mut targets = Targets::new(expires);
        targets.version = version;
        targets.targets.insert(
            "crates/trusted-keys.json".into(),
            TargetFile::from_bytes(&keys, &[HashAlgorithm::Sha256]),
        );
        let mut snapshot = Snapshot::new(expires);
        snapshot.version = version;
        snapshot.meta = BTreeMap::from([("targets.json".into(), MetaFile::new(version))]);
        let mut timestamp = Timestamp::new(expires);
        timestamp.version = version;
        timestamp.meta = BTreeMap::from([("snapshot.json".into(), MetaFile::new(version))]);
        for (name, data) in [
            ("targets.json", sign_metadata(targets, &self.tuf_key)),
            ("snapshot.json", sign_metadata(snapshot, &self.tuf_key)),
            ("timestamp.json", sign_metadata(timestamp, &self.tuf_key)),
        ] {
            fs::write(metadata_dir.join(name), data).unwrap();
        }
    }
}

/// Moves the index file of `name` into the merkle tree, so that it can only
/// be found through the signed root. Returns the new root.
fn move_to_tree(store: &MerkleStore<MerkleDir>, dir: &std::path::Path, name: &str) -> SizedHash {
    futures::executor::block_on(async {
        let path = dir.join(make_dep_path(name, false));
        store
            .put_object(name, fs::read(&path).unwrap())
            .await
            .unwrap();
        fs::remove_file(path).unwrap();
        store.commit().await.unwrap();
        store.root().unwrap()
    })
}

/// The cached `config.json` of the only registry Cargo has used.
fn cached_config_path() -> PathBuf {
    let index = paths::cargo_home().join("registry/index");
    let mut dirs = fs::read_dir(index).unwrap();
    let dir = dirs.next().unwrap().unwrap().path();
    assert!(dirs.next().is_none());
    dir.join("config.json")
}

fn project_with_bar() -> Project {
    project()
        .file(
            "Cargo.toml",
            r#"
                [package]
                name = "foo"
                version = "0.0.1"
                edition = "2015"

                [dependencies]
                bar = "0.0.1"
            "#,
        )
        .file("src/main.rs", "fn main() {}")
        .build()
}

#[cargo_test]
fn signed_index() {
    let _registry = TufRegistry::new();
    let p = project_with_bar();

    p.cargo("fetch -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .with_stderr_data(str![[r#"
[UPDATING] `dummy-registry` index
[LOCKING] 1 package to highest compatible version
[DOWNLOADING] crates ...
[DOWNLOADED] bar v0.0.1 (registry `dummy-registry`)

"#]])
        .run();
}

#[cargo_test]
fn signature_ignored_without_flag() {
    let _registry = TufRegistry::new();
    let p = project_with_bar();

    // `bar` is only in the merkle tree, which Cargo does not use without `-Ztuf`.
    p.cargo("fetch")
        .with_status(101)
        .with_stderr_data(str![[r#"
[UPDATING] `dummy-registry` index
[ERROR] no matching package named `bar` found
location searched: `dummy-registry` index (which is replacing registry `crates-io`)
required by package `foo v0.0.1 ([ROOT]/foo)`

"#]])
        .run();
}

#[cargo_test]
fn unsigned_merkle() {
    let registry = TufRegistry::new();
    registry.write_config(&json!({
        "dl": registry.dl,
        "merkle": { "sha256": registry.merkle_root.to_string() },
    }));
    let p = project_with_bar();

    // The merkle protocol works without signing, and does not pin the registry to TUF.
    p.cargo("fetch -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .with_stderr_data(str![[r#"
[UPDATING] `dummy-registry` index
[LOCKING] 1 package to highest compatible version
[DOWNLOADING] crates ...
[DOWNLOADED] bar v0.0.1 (registry `dummy-registry`)

"#]])
        .run();
    registry.write_config(&registry.signed_config(1));
    p.cargo("generate-lockfile -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .run();
}

#[cargo_test]
fn tampered_config() {
    let registry = TufRegistry::new();
    let mut config = registry.signed_config(1);
    config["signed"]["data"]["dl"] = "http://127.0.0.1:1/evil".into();
    registry.write_config(&config);
    let p = project_with_bar();

    p.cargo("fetch -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .with_status(101)
        .with_stderr_data(str![[r#"
[UPDATING] `dummy-registry` index
[ERROR] failed to get `bar` as a dependency of package `foo v0.0.1 ([ROOT]/foo)`

Caused by:
  failed to load source for dependency `bar`

Caused by:
  unable to update registry `crates-io`

Caused by:
  failed to query replaced source registry `crates-io`

Caused by:
  failed to verify the signature of config.json

Caused by:
  0 of the required 1 signatures are valid

"#]])
        .run();
}

#[cargo_test]
fn unsigned_fields_ignored() {
    let registry = TufRegistry::new();
    let mut config = registry.signed_config(1);
    // Downloads still go to the signed `dl`.
    config["dl"] = "http://127.0.0.1:1/evil".into();
    config["api"] = "http://127.0.0.1:1/evil".into();
    registry.write_config(&config);
    let p = project_with_bar();

    p.cargo("fetch -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .with_stderr_data(str![[r#"
[UPDATING] `dummy-registry` index
[LOCKING] 1 package to highest compatible version
[DOWNLOADING] crates ...
[DOWNLOADED] bar v0.0.1 (registry `dummy-registry`)

"#]])
        .run();

    // The signed part has no `api`, so the registry has no API, whatever the
    // unsigned part says. Otherwise the token would be sent to the unsigned `api`.
    p.cargo("owner --list bar --registry dummy-registry -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .with_status(101)
        .with_stderr_data(str![[r#"
[UPDATING] `dummy-registry` index
[ERROR] registry `dummy-registry` does not support API commands

"#]])
        .run();
}

#[cargo_test]
fn expired_config() {
    let registry = TufRegistry::new();
    registry.write_config(&registry.signed_config_with(1, |payload| {
        payload["expires"] = "2020-01-01T00:00:00Z".into();
    }));
    let p = project_with_bar();

    p.cargo("fetch -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .with_status(101)
        .with_stderr_data(str![[r#"
[UPDATING] `dummy-registry` index
[ERROR] failed to get `bar` as a dependency of package `foo v0.0.1 ([ROOT]/foo)`

Caused by:
  failed to load source for dependency `bar`

Caused by:
  unable to update registry `crates-io`

Caused by:
  failed to query replaced source registry `crates-io`

Caused by:
  signed config.json expired at 2020-01-01T00:00:00Z

"#]])
        .run();
}

#[cargo_test]
fn unsigned_config_after_first_use() {
    let registry = TufRegistry::new();
    let p = project_with_bar();
    p.cargo("generate-lockfile -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .run();

    // Removing the signature must not turn verification off.
    registry.write_config(&json!({ "dl": registry.dl }));
    p.cargo("generate-lockfile -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .with_status(101)
        .with_stderr_data(str![[r#"
[UPDATING] `dummy-registry` index
[ERROR] failed to get `bar` as a dependency of package `foo v0.0.1 ([ROOT]/foo)`

Caused by:
  failed to load source for dependency `bar`

Caused by:
  unable to update registry `crates-io`

Caused by:
  failed to query replaced source registry `crates-io`

Caused by:
  config.json is not signed, but this registry has used TUF before

"#]])
        .run();
}

#[cargo_test]
fn rollback() {
    let registry = TufRegistry::new();
    registry.write_config(&registry.signed_config(3));
    let p = project_with_bar();
    p.cargo("generate-lockfile -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .run();

    // An older config.json, even with a valid signature.
    registry.write_config(&registry.signed_config(2));
    p.cargo("generate-lockfile -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .with_status(101)
        .with_stderr_data(str![[r#"
[UPDATING] `dummy-registry` index
[ERROR] failed to get `bar` as a dependency of package `foo v0.0.1 ([ROOT]/foo)`

Caused by:
  failed to load source for dependency `bar`

Caused by:
  unable to update registry `crates-io`

Caused by:
  failed to query replaced source registry `crates-io`

Caused by:
  signed config.json version 2 is older than 3

"#]])
        .run();
}

#[cargo_test]
fn key_rotation_recovers_from_fast_forward() {
    let mut registry = TufRegistry::new();
    let p = project_with_bar();

    // An attacker with the online key signs an inflated version.
    let inflated = registry.signed_config(1_000_000);
    registry.write_config(&inflated);
    p.cargo("generate-lockfile -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .run();
    registry.write_config(&registry.signed_config(2));
    p.cargo("generate-lockfile -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .with_status(101)
        .with_stderr_data(str![[r#"
[UPDATING] `dummy-registry` index
[ERROR] failed to get `bar` as a dependency of package `foo v0.0.1 ([ROOT]/foo)`

Caused by:
  failed to load source for dependency `bar`

Caused by:
  unable to update registry `crates-io`

Caused by:
  failed to query replaced source registry `crates-io`

Caused by:
  signed config.json version 2 is older than 1000000

"#]])
        .run();

    // Rotating the online key lets the version start over...
    registry.rotate_online_key("online-b");
    registry.write_config(&registry.signed_config(2));
    p.cargo("generate-lockfile -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .with_stderr_data(str![[r#"
[UPDATING] `dummy-registry` index
[LOCKING] 1 package to highest compatible version

"#]])
        .run();

    // ...and the old key is no longer trusted.
    registry.write_config(&inflated);
    p.cargo("generate-lockfile -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .with_status(101)
        .with_stderr_data(str![[r#"
[UPDATING] `dummy-registry` index
[ERROR] failed to get `bar` as a dependency of package `foo v0.0.1 ([ROOT]/foo)`

Caused by:
  failed to load source for dependency `bar`

Caused by:
  unable to update registry `crates-io`

Caused by:
  failed to query replaced source registry `crates-io`

Caused by:
  failed to verify the signature of config.json

Caused by:
  0 of the required 1 signatures are valid

"#]])
        .run();
}

#[cargo_test]
fn cached_index_used_without_update() {
    let mut registry = TufRegistry::new();
    let p = project_with_bar();
    p.cargo("fetch -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .run();

    // Another project updates to a new root, which changes `bar`'s part of
    // the tree without fetching it.
    registry.publish("bar", "0.0.2");
    registry.publish("baz", "0.0.1");
    registry.write_config(&registry.signed_config(2));
    let other = project()
        .at("other")
        .file(
            "Cargo.toml",
            r#"
                [package]
                name = "other"
                version = "0.0.1"
                edition = "2015"

                [dependencies]
                baz = "0.0.1"
            "#,
        )
        .file("src/main.rs", "fn main() {}")
        .build();
    other
        .cargo("generate-lockfile -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .run();

    // Without an update, the cached index file is used without walking the
    // tree, so no tree nodes are needed.
    let merkle = registry.dir.join("merkle");
    let hidden = registry.dir.join("merkle-hidden");
    fs::rename(&merkle, &hidden).unwrap();
    p.cargo("fetch -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .with_stderr_data(str![[r#""#]])
        .run();
    p.cargo("fetch -Ztuf --offline")
        .masquerade_as_nightly_cargo(&["tuf"])
        .with_stderr_data(str![[r#""#]])
        .run();

    // An update still walks the tree, and finds the new version.
    fs::rename(&hidden, &merkle).unwrap();
    p.cargo("update -Ztuf --verbose")
        .masquerade_as_nightly_cargo(&["tuf"])
        .with_stderr_data(str![[r#"
[UPDATING] `dummy-registry` index
[LOCKING] 0 packages to highest compatible versions
[UNCHANGED] bar v0.0.1 (available: v0.0.2)
[NOTE] to see how you depend on a package, run `cargo tree --invert <dep>@<ver>`

"#]])
        .run();
}

#[cargo_test]
fn expired_cached_config() {
    let registry = TufRegistry::new();
    let p = project_with_bar();
    p.cargo("fetch -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .run();

    // The config expires, both in the cache and on the server.
    let expired = registry.signed_config_with(1, |payload| {
        payload["expires"] = "2020-01-01T00:00:00Z".into();
    });
    registry.write_config(&expired);
    fs::write(
        cached_config_path(),
        serde_json::to_vec_pretty(&expired).unwrap(),
    )
    .unwrap();

    // Without an update, the cached config is still used.
    p.cargo("fetch -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .with_stderr_data(str![[r#""#]])
        .run();

    // An update downloads the config, and rejects it.
    p.cargo("update -Ztuf")
        .masquerade_as_nightly_cargo(&["tuf"])
        .with_status(101)
        .with_stderr_data(str![[r#"
[UPDATING] `dummy-registry` index
[ERROR] failed to get `bar` as a dependency of package `foo v0.0.1 ([ROOT]/foo)`

Caused by:
  failed to load source for dependency `bar`

Caused by:
  unable to update registry `crates-io`

Caused by:
  failed to query replaced source registry `crates-io`

Caused by:
  signed config.json expired at 2020-01-01T00:00:00Z

"#]])
        .run();
}
