#[test]
fn print_sizes() {
    use std::mem::size_of;
    println!("Bytes            = {}", size_of::<bytes::Bytes>());
    println!("Value            = {}", size_of::<daikon_core::Value>());
    println!(
        "HashMap<Bytes,f64> = {}",
        size_of::<std::collections::HashMap<bytes::Bytes, f64>>()
    );
    println!(
        "HashSet<Bytes>   = {}",
        size_of::<std::collections::HashSet<bytes::Bytes>>()
    );
    println!(
        "HashMap<Bytes,Bytes> = {}",
        size_of::<std::collections::HashMap<bytes::Bytes, bytes::Bytes>>()
    );
    println!(
        "VecDeque<Bytes>  = {}",
        size_of::<std::collections::VecDeque<bytes::Bytes>>()
    );
    println!(
        "BTreeMap         = {}",
        size_of::<std::collections::BTreeMap<u64, u64>>()
    );
    println!("serde_json::Value= {}", size_of::<serde_json::Value>());
    println!(
        "Option<Instant>  = {}",
        size_of::<Option<std::time::Instant>>()
    );
}
