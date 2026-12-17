fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 6 {
        eprintln!("usage: sign_hap <in> <out> <key> <cert> <profile>");
        std::process::exit(2);
    }
    if let Err(error) =
        yopu_hdc_bridge::signing::sign_hap(&args[1], &args[2], &args[3], &args[4], &args[5])
    {
        eprintln!("{error}");
        std::process::exit(1);
    }
}
