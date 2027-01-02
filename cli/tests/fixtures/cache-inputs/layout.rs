manifest_probe::record!();

pub fn record_size() -> usize {
    std::mem::size_of::<Record>()
}
