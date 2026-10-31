fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() != 1 {
        return Err("usage: spider-validator <private-lab-config.json>".into());
    }
    spider_chain::bft_runtime::run(&args[0])
}
