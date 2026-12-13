use include_dir::{Dir, include_dir};

const ASSETS: Dir<'static> = include_dir!("$CARGO_MANIFEST_DIR/assets");

pub fn modified() -> u64 {
    ASSETS.files().next().unwrap().metadata().unwrap().modified()
        .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()
}
