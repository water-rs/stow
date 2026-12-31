#[link(name = "forwarded")]
unsafe extern "C" {
    fn forwarded_num() -> i32;
}

fn main() {
    let expected: i32 = std::env::args().nth(1).unwrap().parse().unwrap();
    assert_eq!(unsafe { forwarded_num() }, expected);
}
