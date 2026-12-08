//! Is the node encode/decode path the bottleneck? Run with --release.
use std::time::Instant;
use thalam::node::Node;

fn main() {
    // A leaf as it exists in a real tree: ~111 keys filling a 4 KiB page.
    let mut leaf = Node::new_leaf();
    let mut keys = 0u32;
    while !leaf.is_overfull() {
        leaf.leaf_insert(format!("k{keys:06}").as_bytes(), b"a typical row value")
            .unwrap();
        keys += 1;
    }
    let encoded = leaf.encode().unwrap();
    println!(
        "leaf: {} keys, {} bytes encoded\n",
        leaf.len(),
        encoded.len()
    );

    const N: u32 = 100_000;

    let t = Instant::now();
    for _ in 0..N {
        std::hint::black_box(Node::decode(&encoded).unwrap());
    }
    let decode = t.elapsed().as_secs_f64() * 1e9 / N as f64;

    let t = Instant::now();
    for _ in 0..N {
        std::hint::black_box(leaf.encode().unwrap());
    }
    let encode = t.elapsed().as_secs_f64() * 1e9 / N as f64;

    // What a single insert actually does: decode, insert, encode.
    let t = Instant::now();
    for i in 0..N {
        let mut n = Node::decode(&encoded).unwrap();
        n.leaf_insert(format!("k{i:06}x").as_bytes(), b"value")
            .unwrap();
        std::hint::black_box(n.encode().unwrap());
    }
    let full = t.elapsed().as_secs_f64() * 1e9 / N as f64;

    // A search alone, on an already-decoded node.
    let decoded = Node::decode(&encoded).unwrap();
    let t = Instant::now();
    for i in 0..N {
        let _ = std::hint::black_box(decoded.search(format!("k{:06}", i % keys).as_bytes()));
    }
    let search = t.elapsed().as_secs_f64() * 1e9 / N as f64;

    println!("{:<34} {:>10}", "operation", "ns/op");
    println!("{}", "-".repeat(46));
    println!("{:<34} {:>7.0} ns", "Node::decode (111 keys)", decode);
    println!("{:<34} {:>7.0} ns", "Node::encode (111 keys)", encode);
    println!("{:<34} {:>7.0} ns", "decode + insert + encode", full);
    println!("{:<34} {:>7.0} ns", "search (already decoded)", search);
    println!("\nfor reference: page read 33 ns, page write 37 ns");
    println!("btree_get is 7130 ns, btree_insert 9260 ns");
}
