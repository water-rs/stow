use include_dir::{Dir, include_dir};

const ASSETS: Dir<'static> = include_dir!("$CARGO_MANIFEST_DIR/assets");

pub fn count() -> usize {
    ASSETS.entries().len()
}
