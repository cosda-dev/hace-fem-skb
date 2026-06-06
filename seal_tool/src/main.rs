use std::path::Path;

use ed25519_dalek::{SigningKey, VerifyingKey};
use hace_fem_skb::{
    build_skb, flags as skb_flags, seal_policy, seal_skb, sign_target, split_sealed, verify, Keypair,
    LicenseBlock, SkbFileView,
};
use rr_fem_zes::{
    compute_input_hash, ExecutionContext, LiteExecutionInput, NoopLiteBatchAnchor, ZELiteEngine, ZESlot,
};
use rr_ze_lite::LenientSignatureEngine;

fn usage() {
    eprintln!(
        "usage:
  seal-tool keygen <secret_out> <public_out> [--seed <hex64>]
  seal-tool forge <intel_in> <output.skb> --bitcode <u64|0x..> [--flags <u16|0x..>] [--slot <u16|0x..>] [--timestamp <u64>]
  seal-tool seal <input.skb> <output.skb> --secret-key <hex|@file> --aid <hex32> --expiry <u64> [--policy <u16|0x..>]
  seal-tool verify <input.skb> --public-key <hex|@file> [--aid <hex32>] [--now <u64>]"
    );
}

fn read_arg(args: &[String], key: &str) -> Option<String> {
    let mut i = 0usize;
    while i + 1 < args.len() {
        if args[i] == key {
            return Some(args[i + 1].clone());
        }
        i += 1;
    }
    None
}

fn parse_u16(v: &str) -> Result<u16, String> {
    if let Some(hex) = v.strip_prefix("0x") {
        u16::from_str_radix(hex, 16).map_err(|e| e.to_string())
    } else {
        v.parse::<u16>().map_err(|e| e.to_string())
    }
}

fn parse_u64(v: &str) -> Result<u64, String> {
    if let Some(hex) = v.strip_prefix("0x") {
        u64::from_str_radix(hex, 16).map_err(|e| e.to_string())
    } else {
        v.parse::<u64>().map_err(|e| e.to_string())
    }
}

fn parse_hex(bytes_hex: &str, expected_len: usize) -> Result<Vec<u8>, String> {
    let clean = bytes_hex.trim();
    if clean.len() != expected_len * 2 {
        return Err(format!(
            "hex length mismatch: got {}, expected {}",
            clean.len(),
            expected_len * 2
        ));
    }
    let mut out = Vec::with_capacity(expected_len);
    let mut i = 0usize;
    while i < clean.len() {
        let b = u8::from_str_radix(&clean[i..i + 2], 16).map_err(|e| e.to_string())?;
        out.push(b);
        i += 2;
    }
    Ok(out)
}

fn load_hex_value(arg: &str) -> Result<String, String> {
    if let Some(path) = arg.strip_prefix('@') {
        let txt = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        Ok(txt.trim().to_string())
    } else {
        Ok(arg.to_string())
    }
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect::<String>()
}

fn now_epoch_secs() -> Result<u64, String> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?;
    Ok(now.as_secs())
}

fn main() {
    let args = std::env::args().collect::<Vec<_>>();
    if args.len() < 2 {
        usage();
        std::process::exit(2);
    }
    let cmd = args[1].as_str();
    let rest = &args[2..];

    let result = match cmd {
        "keygen" => cmd_keygen(rest),
        "forge" => cmd_forge(rest),
        "seal" => cmd_seal(rest),
        "verify" => cmd_verify(rest),
        _ => {
            usage();
            Err("unknown command".to_string())
        }
    };

    if let Err(err) = result {
        eprintln!("error: {err}");
        std::process::exit(1);
    }
}

fn derive_event_id(bitcode: u64, payload: &[u8]) -> [u8; 16] {
    let mut event_id = [0u8; 16];
    event_id[0..8].copy_from_slice(&bitcode.to_le_bytes());
    let fp = compute_input_hash(&[0u8; 16], payload);
    event_id[8..16].copy_from_slice(&fp[..8]);
    event_id
}

fn cmd_forge(args: &[String]) -> Result<(), String> {
    if args.len() < 2 {
        usage();
        return Err("forge requires <intel_in> <output.skb>".to_string());
    }
    let input = &args[0];
    let output = &args[1];
    let bitcode = parse_u64(&read_arg(args, "--bitcode").ok_or("missing --bitcode")?)?;
    let flags = match read_arg(args, "--flags") {
        Some(v) => parse_u16(&v)?,
        None => skb_flags::SIMD_READY,
    };
    let slot = match read_arg(args, "--slot") {
        Some(v) => ZESlot::from_u16(parse_u16(&v)?),
        None => ZESlot::AIAdvisor,
    };
    let timestamp = match read_arg(args, "--timestamp") {
        Some(v) => parse_u64(&v)?,
        None => now_epoch_secs()?,
    };

    let payload = std::fs::read(input).map_err(|e| e.to_string())?;
    if payload.is_empty() {
        return Err("intel input is empty".to_string());
    }

    // ZE evidence replaces Python-side hashing and produces deterministic event hash.
    let event_id = derive_event_id(bitcode, &payload);
    let mut lite_input = LiteExecutionInput::new(slot, event_id, payload.clone(), timestamp);
    lite_input.execution = ExecutionContext {
        dim_hash: [0u8; 32],
        rc_hash: bitcode as u128,
        causality_seq: 0,
        causality_hash: 0,
    };

    let mut engine = ZELiteEngine::new(LenientSignatureEngine, NoopLiteBatchAnchor::default());
    let evidence = engine.execute(lite_input).map_err(|e| e.to_string())?;
    let mut aura_hash = [0u8; 16];
    aura_hash.copy_from_slice(&evidence.event_hash[..16]);

    let skb = build_skb(bitcode, flags, aura_hash, &payload);
    let parsed = SkbFileView::parse(&skb).map_err(|_| "forge produced invalid skb".to_string())?;
    if !parsed.verify_checksum() {
        return Err("forge checksum verification failed".to_string());
    }

    std::fs::write(output, skb).map_err(|e| e.to_string())?;
    println!("forged {input} -> {output}");
    println!("ze_event_hash={}", bytes_to_hex(&evidence.event_hash));
    Ok(())
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    if args.len() < 2 {
        usage();
        return Err("keygen requires <secret_out> <public_out>".to_string());
    }
    let secret_out = &args[0];
    let public_out = &args[1];
    let seed_opt = read_arg(args, "--seed");

    let keypair = if let Some(seed_hex) = seed_opt {
        let seed = parse_hex(&seed_hex, 32)?;
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&seed);
        Keypair::from_seed(raw)
    } else {
        Keypair::generate()
    };

    let secret_hex = keypair
        .signing
        .to_bytes()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<String>();
    let public_hex = keypair
        .verify
        .to_bytes()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<String>();

    std::fs::write(secret_out, format!("{secret_hex}\n")).map_err(|e| e.to_string())?;
    std::fs::write(public_out, format!("{public_hex}\n")).map_err(|e| e.to_string())?;
    println!("wrote keypair");
    Ok(())
}

fn cmd_seal(args: &[String]) -> Result<(), String> {
    if args.len() < 2 {
        usage();
        return Err("seal requires <input.skb> <output.skb>".to_string());
    }
    let input = &args[0];
    let output = &args[1];
    let secret_arg = read_arg(args, "--secret-key").ok_or("missing --secret-key")?;
    let aid_hex = read_arg(args, "--aid").ok_or("missing --aid")?;
    let expiry = read_arg(args, "--expiry")
        .ok_or("missing --expiry")?
        .parse::<u64>()
        .map_err(|e| e.to_string())?;
    let policy = match read_arg(args, "--policy") {
        Some(v) => parse_u16(&v)?,
        None => seal_policy::EXECUTE_ALLOWED,
    };

    let secret_hex = load_hex_value(&secret_arg)?;
    let secret = parse_hex(&secret_hex, 32)?;
    let mut secret_raw = [0u8; 32];
    secret_raw.copy_from_slice(&secret);
    let signing = SigningKey::from_bytes(&secret_raw);

    let aid_raw = parse_hex(&aid_hex, 16)?;
    let mut aid = [0u8; 16];
    aid.copy_from_slice(&aid_raw);

    let bytes = std::fs::read(input).map_err(|e| e.to_string())?;
    let base = if split_sealed(&bytes).is_ok() {
        let tail = LicenseBlock::BYTE_LEN + 64;
        bytes[..bytes.len() - tail].to_vec()
    } else {
        bytes
    };

    let parsed = SkbFileView::parse(&base).map_err(|_| "invalid base skb format".to_string())?;
    if !parsed.verify_checksum() {
        return Err("invalid skb checksum".to_string());
    }

    let sealed = seal_skb(
        &base,
        &signing,
        LicenseBlock {
            aid,
            expiry,
            policy_flags: policy,
        },
    );
    std::fs::write(output, sealed).map_err(|e| e.to_string())?;
    println!("sealed {input} -> {output}");
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    if args.is_empty() {
        usage();
        return Err("verify requires <input.skb>".to_string());
    }
    let input = &args[0];
    let public_arg = read_arg(args, "--public-key").ok_or("missing --public-key")?;
    let expected_aid = read_arg(args, "--aid");
    let now = match read_arg(args, "--now") {
        Some(v) => v.parse::<u64>().map_err(|e| e.to_string())?,
        None => now_epoch_secs()?,
    };

    let public_hex = load_hex_value(&public_arg)?;
    let public = parse_hex(&public_hex, 32)?;
    let mut public_raw = [0u8; 32];
    public_raw.copy_from_slice(&public);
    let verify_key = VerifyingKey::from_bytes(&public_raw).map_err(|e| e.to_string())?;

    let bytes = std::fs::read(Path::new(input)).map_err(|e| e.to_string())?;
    let split = split_sealed(&bytes).map_err(|_| "input is not sealed skb".to_string())?;

    if !split.license.can_execute() {
        return Err("license policy denies execute".to_string());
    }
    if !split.license.is_valid(now) {
        return Err("license expired".to_string());
    }
    if let Some(aid_hex) = expected_aid {
        let aid_raw = parse_hex(&aid_hex, 16)?;
        let mut expected = [0u8; 16];
        expected.copy_from_slice(&aid_raw);
        if split.license.aid != expected {
            return Err("aid mismatch".to_string());
        }
    }

    let target = sign_target(split.skb_without_seal, &split.license);
    if !verify(&verify_key, &target, &split.signature) {
        return Err("signature verification failed".to_string());
    }

    let skb = SkbFileView::parse(split.skb_without_seal).map_err(|_| "invalid skb core".to_string())?;
    if !skb.verify_checksum() {
        return Err("skb checksum invalid".to_string());
    }

    println!("verify ok");
    Ok(())
}
