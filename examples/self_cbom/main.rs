//! cbomops 自身が使う暗号の CBOM (CycloneDX 1.6) を標準出力に書く。ホストの資産は調べない。
//!   cargo tree --locked -e normal --prefix none -f '{p}' | cargo run --locked --example self_cbom > cbomops.cbom.json

mod model;

use std::io::Read;

fn main() -> anyhow::Result<()> {
    let mut tree = String::new();
    std::io::stdin().take(4 << 20).read_to_string(&mut tree)?;
    println!("{}", serde_json::to_string_pretty(&model::build(&tree)?)?);
    Ok(())
}
