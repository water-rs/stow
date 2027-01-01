use std::fs;
use std::path::{Path, PathBuf};

use object::read::archive::ArchiveFile;
use object::{Object as _, ObjectSection as _};
use sha2::{Digest as _, Sha256};

use super::super::tests::{compile, compile_source, host};
use crate::artifact_cache::{
    ArtifactProvenance, CachedArtifactBundle, record_materialized_bundle_outputs,
};
use crate::inject;
use crate::inject::tests::{semantic_test_bundle, semantic_test_parsed_args};

const LIB: &str = "libunpacked-0d8f40d8d8f7201c.rlib";

fn fixture(root: &Path, version: u8, provenance: ArtifactProvenance) -> CachedArtifactBundle {
    let build = root.join("producer");
    let mut flags = vec![format!("-Cdwarf-version={version}")];
    if provenance == ArtifactProvenance::Remote {
        flags.push(format!(
            "--remap-path-prefix={}=stow-ci://compiler-output",
            build.display()
        ));
    }
    compile(&build, 1, &flags);
    let bundle = cached_rlib(root, &build, provenance);
    fs::remove_dir_all(build).unwrap();
    bundle
}

fn cached_rlib(root: &Path, build: &Path, provenance: ArtifactProvenance) -> CachedArtifactBundle {
    let mut bundle = semantic_test_bundle(root.join("cache"), root, LIB);
    let bytes = fs::read(build.join(LIB)).unwrap();
    bundle.compile_key = "0d8f40d8d8f7201c".repeat(4);
    "unpacked".clone_into(&mut bundle.crate_name);
    "0d8f40d8d8f7201c".clone_into(&mut bundle.c_metadata);
    bundle.target = host();
    bundle.provenance = provenance;
    bundle.profile.debuginfo = 1;
    bundle.emit = vec!["link".to_owned()];
    stow_types::bundle::STOW_RLIB_MEDIA_TYPE.clone_into(&mut bundle.outputs[0].media_type);
    bundle.outputs[0].sha256 = hex::encode(Sha256::digest(&bytes));
    let path = bundle.output_source_path(&bundle.outputs[0]);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, bytes).unwrap();
    bundle
}

fn split_pair(bytes: &[u8]) -> (&[u8], &[u8], &str) {
    let archive = ArchiveFile::parse(bytes).unwrap();
    let member = |ext: &[u8]| {
        archive
            .members()
            .map(Result::unwrap)
            .find(|entry| entry.name().ends_with(ext))
            .unwrap()
    };
    let obj = member(b".rcgu.o");
    let debug = member(b".rcgu.dwo");
    (
        obj.data(bytes).unwrap(),
        debug.data(bytes).unwrap(),
        std::str::from_utf8(debug.name()).unwrap(),
    )
}

fn verify(out: &Path, bytes: &[u8], original: &[u8]) -> PathBuf {
    let (obj, debug, name) = split_pair(bytes);
    let (old_obj, old_debug, _) = split_pair(original);
    assert_eq!(debug, old_debug);
    let file = object::File::parse(obj).unwrap();
    let old = object::File::parse(old_obj).unwrap();
    let (id, offset) = super::unit(&file, false).unwrap();
    assert_eq!(id, super::unit(&old, false).unwrap().0);
    for (before, after) in old.sections().zip(file.sections()) {
        assert_eq!(before.name().unwrap(), after.name().unwrap());
        if before.name().unwrap() != ".debug_str" {
            assert_eq!(before.data().unwrap(), after.data().unwrap());
        }
    }
    let strings = file.section_by_name(".debug_str").unwrap().data().unwrap();
    let path = out.join(name);
    assert_eq!(
        &strings[offset..],
        path.as_os_str()
            .as_encoded_bytes()
            .iter()
            .copied()
            .chain([0])
            .collect::<Vec<_>>()
    );
    assert_eq!(fs::read(&path).unwrap(), debug);
    path
}

#[tokio::test]
async fn split_dwarf_rebases_local_and_public_aliases_but_preserves_the_instance() {
    for (version, provenance) in [
        (4, ArtifactProvenance::Remote),
        (5, ArtifactProvenance::Local),
    ] {
        let root = tempfile::tempdir().unwrap();
        let bundle = fixture(root.path(), version, provenance);
        let config = crate::artifact_cache::tests::test_config(root.path());
        let source = bundle.output_source_path(&bundle.outputs[0]);
        let original = fs::read(&source).unwrap();
        let mut parsed = semantic_test_parsed_args(&root.path().join("deps"));
        parsed.crate_name.clone_from(&bundle.crate_name);
        parsed.target = Some(bundle.target.clone());
        parsed.extra_filename = "-1122334455667788".to_owned();
        parsed.debuginfo = Some("1".to_owned());
        parsed
            .extra_codegen
            .push("-C split-debuginfo=unpacked".to_owned());
        parsed.emit = bundle.emit.iter().cloned().collect();
        inject::write_artifacts(&parsed, &bundle, &bundle.target)
            .await
            .unwrap();
        assert_eq!(
            fs::read(parsed.output_rlib_path().unwrap()).unwrap(),
            original
        );
        for dir in ["deps", "moved/deps"] {
            let out = root.path().join(dir);
            parsed.out_dir = Some(out.clone());
            let receipt = inject::write_artifacts_with_tracked_files_gated(
                &parsed,
                &bundle,
                &bundle.target,
                None,
                &config.exec_write_gate,
            )
            .await
            .unwrap();
            assert_eq!(receipt.paths.len(), 2);
            for (path, digest) in &receipt.paths {
                let bytes = fs::read(path).unwrap();
                verify(&out, &bytes, &original);
                assert_eq!(*digest, hex::encode(Sha256::digest(&bytes)));
                assert_ne!(digest, &bundle.outputs[0].sha256);
            }
            let expected = receipt.paths.clone();
            record_materialized_bundle_outputs(&config, &bundle, receipt)
                .await
                .unwrap();
            let pool = config.state_db_pool().await.unwrap();
            for (path, digest) in expected {
                let row: (String, String) = sqlx::query_as(
                    "SELECT instance, file_id FROM materialized_outputs WHERE output_path = ?",
                )
                .bind(path.to_str().unwrap())
                .fetch_one(&pool)
                .await
                .unwrap();
                assert_eq!(row, (bundle.instance(), digest));
            }
        }
        assert_eq!(fs::read(source).unwrap(), original);
    }
}

#[tokio::test]
async fn closure_aliases_share_a_relocated_copy_and_repair_changed_sidecars() {
    let root = tempfile::tempdir().unwrap();
    let bundle = fixture(root.path(), 4, ArtifactProvenance::Remote);
    let source = bundle.output_source_path(&bundle.outputs[0]);
    let original = fs::read(&source).unwrap();
    let copies = inject::closure::ClosureCopies::default();
    let gate = crate::wrapper_shim::ExecWriteGate::default();
    let mut first = None;
    for index in 0..3 {
        let out = root
            .path()
            .join(format!("debug/build/consumer/{index:016x}/out"));
        let receipt =
            inject::materialize_original_outputs_gated(&out, &bundle, Some(&copies), &gate)
                .await
                .unwrap();
        let (path, digest) = &receipt.paths[0];
        let copy = path.canonicalize().unwrap();
        assert_eq!(first.get_or_insert_with(|| copy.clone()), &copy);
        let bytes = fs::read(&copy).unwrap();
        assert_eq!(*digest, hex::encode(Sha256::digest(&bytes)));
        let sidecar = verify(copy.parent().unwrap(), &bytes, &original);
        if index == 1 {
            fs::write(sidecar, b"changed").unwrap();
        }
    }
}

fn mixed_bundle(root: &Path) -> CachedArtifactBundle {
    use stow_types::bundle::STOW_STATICLIB_MEDIA_TYPE;
    let build = root.join("native");
    super::super::tests::compile_mixed(&build);
    let mut bundle = cached_rlib(root, &build, ArtifactProvenance::Remote);
    let name = LIB.replace(".rlib", ".a");
    let original = fs::read(build.join(&name)).unwrap();
    let digest = hex::encode(Sha256::digest(&original));
    let file = stow_types::bundle::ArtifactBundleFile {
        file_name: name,
        media_type: STOW_STATICLIB_MEDIA_TYPE.to_owned(),
        sha256: digest,
    };
    let source = bundle.output_source_path(&file);
    fs::write(&source, &original).unwrap();
    bundle.outputs.push(file);
    bundle
        .crate_types
        .push(stow_types::artifact::RustCrateType::Staticlib);
    fs::remove_dir_all(&build).unwrap();
    bundle
}

fn verify_static(out: &Path, bytes: &[u8], original: &[u8]) {
    verify(out, bytes, original);
    let files = super::static_units(bytes).unwrap();
    assert_eq!(files.len(), 2);
    assert_eq!(files, super::static_units(original).unwrap());
    let archive = ArchiveFile::parse(bytes).unwrap();
    for (name, data) in files {
        let path = out.join(name);
        assert_eq!(fs::read(&path).unwrap(), data);
        let object = name.replace(".rcgu.dwo", ".rcgu.o");
        let member = archive
            .members()
            .map(Result::unwrap)
            .find(|m| m.name() == object.as_bytes())
            .unwrap();
        let file = object::File::parse(member.data(bytes).unwrap()).unwrap();
        let (_, offset) = super::unit(&file, false).unwrap();
        let strings = file.section_by_name(".debug_str").unwrap().data().unwrap();
        assert_eq!(
            std::ffi::CStr::from_bytes_with_nul(&strings[offset..])
                .unwrap()
                .to_bytes(),
            path.as_os_str().as_encoded_bytes()
        );
    }
}

#[tokio::test]
async fn split_dwarf_in_a_mixed_static_library_uses_private_verified_companions() {
    let root = tempfile::tempdir().unwrap();
    let bundle = mixed_bundle(root.path());
    let file = &bundle.outputs[1];
    let digest = &file.sha256;
    let source = bundle.output_source_path(file);
    let original = fs::read(&source).unwrap();
    let out = root.path().join("deps");
    let mut parsed = semantic_test_parsed_args(&out);
    parsed.crate_name.clone_from(&bundle.crate_name);
    parsed.crate_types.push("staticlib".to_owned());
    parsed.target = Some(bundle.target.clone());
    parsed.extra_filename = "-1122334455667788".to_owned();
    parsed.debuginfo = Some("1".to_owned());
    parsed
        .extra_codegen
        .push("-C split-debuginfo=unpacked".to_owned());
    parsed.emit = bundle.emit.iter().cloned().collect();
    let native = parsed
        .output_staticlib_path(&bundle.target)
        .unwrap()
        .unwrap();
    inject::write_artifacts(&parsed, &bundle, &bundle.target)
        .await
        .unwrap();
    assert_eq!(fs::read(&native).unwrap(), original);
    let private = out.join(format!(".stow-dwo-{digest}"));
    assert!(!private.exists());
    let other = root.path().join("other");
    fs::create_dir(&other).unwrap();
    std::os::unix::fs::symlink(&other, &private).unwrap();
    let gate = crate::wrapper_shim::ExecWriteGate::default();
    let serve = || {
        inject::write_artifacts_with_tracked_files_gated(
            &parsed,
            &bundle,
            &bundle.target,
            None,
            &gate,
        )
    };
    assert!(serve().await.is_err());
    assert_eq!(fs::read_dir(other).unwrap().count(), 0);
    fs::remove_file(&private).unwrap();
    let receipt = serve().await.unwrap();
    assert_eq!(receipt.paths.len(), 4);
    for (path, installed) in receipt.paths {
        if path.extension().unwrap() == "a" {
            let bytes = fs::read(path).unwrap();
            assert_ne!(*digest, installed);
            assert_eq!(installed, hex::encode(Sha256::digest(&bytes)));
            verify_static(&private, &bytes, &original);
        }
    }
    let alias = root
        .path()
        .join("debug/build/consumer/0123456789abcdef/out");
    let copies = inject::closure::ClosureCopies::default();
    let receipt = inject::materialize_original_outputs_gated(&alias, &bundle, Some(&copies), &gate)
        .await
        .unwrap();
    let copy = receipt
        .paths
        .iter()
        .find(|(p, _)| p.extension().unwrap() == "a")
        .unwrap()
        .0
        .canonicalize()
        .unwrap();
    verify_static(
        &copy.parent().unwrap().join(private.file_name().unwrap()),
        &fs::read(copy).unwrap(),
        &original,
    );
    assert_eq!(fs::read(source).unwrap(), original);

    let (_, _, name) = split_pair(&original);
    let pos = original
        .windows(name.len())
        .position(|s| s == name.as_bytes())
        .unwrap();
    let last = pos + name.len() - 1;
    let mut invalid = original;
    // Hide one .dwo from the archive directory while retaining the other
    // pair and both skeletons. A plain .rcgu.o need not have a companion.
    invalid[last] = b'x';
    let error = super::static_units(&invalid).unwrap_err();
    assert!(error.to_string().contains("missing static debug unit for"));
    invalid[last] = b'o';
    invalid[pos] ^= 1;
    assert!(super::static_units(&invalid).is_err());
    invalid[pos] = b'/';
    assert!(super::static_units(&invalid).is_err());
}

#[test]
fn relative_output_paths_are_resolved_once() {
    let root = tempfile::tempdir_in(".").unwrap();
    let bundle = fixture(root.path(), 5, ArtifactProvenance::Remote);
    let original = fs::read(bundle.output_source_path(&bundle.outputs[0])).unwrap();
    let out = Path::new(root.path().file_name().unwrap()).join("relative");
    fs::create_dir(&out).unwrap();
    let files = super::super::sidecars(LIB, &original, &bundle.target, bundle.provenance).unwrap();
    let path = out.join(LIB);
    let digest =
        super::super::project(&out, &original, files, std::slice::from_ref(&path), true).unwrap();
    let bytes = fs::read(path).unwrap();
    assert_eq!(digest, hex::encode(Sha256::digest(&bytes)));
    verify(&std::path::absolute(out).unwrap(), &bytes, &original);
}

#[test]
fn unpacked_rlib_can_mix_skeletons_and_units_without_debug_information() {
    let root = tempfile::tempdir().unwrap();
    let build = root.path().join("producer");
    compile_source(
        &build,
        16,
        &[],
        "pub mod a {pub fn add(a:u32)->u32 {a+1}} pub mod b {pub static N:u32=1;}",
    );
    let bytes = fs::read(build.join(LIB)).unwrap();
    fs::remove_dir_all(build).unwrap();
    let original = ArchiveFile::parse(bytes.as_slice()).unwrap();
    let mut skeleton = None;
    let mut empty = None;
    for member in original.members() {
        let member = member.unwrap();
        if let Some(unit) = member.name().strip_suffix(b".rcgu.o") {
            let name = format!("{}.rcgu.dwo", std::str::from_utf8(unit).unwrap());
            let obj = member.data(&bytes[..]).unwrap();
            let file = object::File::parse(obj).unwrap();
            if file.has_debug_symbols() {
                skeleton = Some((obj, name));
            } else {
                empty = Some((obj, name));
            }
        }
    }
    let (obj, name) = skeleton.unwrap();
    let (plain, other) = empty.unwrap();
    for provenance in [ArtifactProvenance::Remote, ArtifactProvenance::Local] {
        let out = tempfile::tempdir_in(root.path()).unwrap();
        let files = super::super::sidecars(LIB, &bytes, &host(), provenance).unwrap();
        let debug = files[name.as_str()];
        let stub = files[other.as_str()];
        assert!(super::rebase_object(obj, stub, Path::new(&name)).is_err());
        assert!(super::rebase_object(plain, debug, Path::new(&name)).is_err());
        assert!(super::rebase_object(stub, stub, Path::new(&other)).is_err());
        let relocated = super::rebase(&bytes, &files, out.path()).unwrap();
        let archive = ArchiveFile::parse(relocated.as_slice()).unwrap();
        let mut changed = Vec::new();
        for (before, after) in original.members().zip(archive.members()) {
            let (before, after) = (before.unwrap(), after.unwrap());
            assert_eq!(before.name(), after.name());
            let old = before.data(&bytes[..]).unwrap();
            let new = after.data(&relocated[..]).unwrap();
            if old != new {
                changed.push(old);
                assert!(new.ends_with(
                    &[out.path().join(&name).as_os_str().as_encoded_bytes(), &[0]].concat()
                ));
            }
        }
        assert_eq!(changed, [obj]);
    }
}

#[test]
fn split_dwarf_rejects_wrong_companions_and_unrelated_names() {
    let root = tempfile::tempdir().unwrap();
    let bundle = fixture(root.path(), 4, ArtifactProvenance::Remote);
    let bytes = fs::read(bundle.output_source_path(&bundle.outputs[0])).unwrap();
    let (obj, debug, name) = split_pair(&bytes);
    assert!(super::rebase_object(obj, debug, &root.path().join("unrelated.dwo")).is_err());
    let mut broken = debug.to_vec();
    let id = super::unit(&object::File::parse(debug).unwrap(), true)
        .unwrap()
        .0
        .0;
    let offset = broken
        .windows(8)
        .position(|s| s == id.to_ne_bytes())
        .unwrap();
    broken[offset] ^= 1;
    assert!(super::rebase_object(obj, &broken, &root.path().join(name)).is_err());
    assert!(super::rebase_object(obj, &[], &root.path().join(name)).is_err());
    let mut renamed = debug.to_vec();
    let start = renamed
        .windows(name.len())
        .position(|s| s == name.as_bytes())
        .unwrap();
    renamed[start] ^= 1;
    assert!(super::rebase_object(obj, &renamed, &root.path().join(name)).is_err());
    let file = object::File::parse(obj).unwrap();
    let index = file.section_by_name(".debug_str").unwrap().index().0;
    let endian = file.endianness();
    let mut allocated = obj.to_vec();
    match &file {
        object::File::Elf32(elf) => {
            super::section(&mut allocated, &file, elf.elf_header(), index)
                .unwrap()
                .sh_flags
                .set_u64(endian, object::elf::SHF_ALLOC)
                .unwrap();
        }
        object::File::Elf64(elf) => {
            super::section(&mut allocated, &file, elf.elf_header(), index)
                .unwrap()
                .sh_flags
                .set(endian, object::elf::SHF_ALLOC);
        }
        _ => unreachable!(),
    }
    assert!(super::rebase_object(&allocated, debug, &root.path().join(name)).is_err());
}
