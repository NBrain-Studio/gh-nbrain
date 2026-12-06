use std::env;
use std::fs;
use std::path::Path;
use std::process;

/// Exact integer-scaled cents/halalas ROUND_HALF_UP VAT calculator (zero IEEE-754 float drift).
pub fn calculate_vat_cents(subtotal_cents: i128, country: &str) -> Result<(i128, i128, &'static str, u32), String> {
    let (rate_pct, curr) = match country.to_uppercase().as_str() {
        "SA" => (15u32, "SAR"),
        "AE" => (5u32, "AED"),
        "EG" => (14u32, "EGP"),
        "BH" => (10u32, "BHD"),
        "OM" => (5u32, "OMR"),
        "JO" => (16u32, "JOD"),
        other => return Err(format!("Unsupported MENA country code: {}", other)),
    };
    let numer = subtotal_cents * (rate_pct as i128);
    let vat_cents = (numer + 50) / 100;
    let total_cents = subtotal_cents + vat_cents;
    Ok((vat_cents, total_cents, curr, rate_pct))
}

pub fn parse_cents(input: &str) -> Result<i128, String> {
    let trimmed = input.trim();
    let parts: Vec<&str> = trimmed.split('.').collect();
    match parts.len() {
        1 => parts[0].parse::<i128>().map(|v| v * 100).map_err(|e| e.to_string()),
        2 => {
            let whole = parts[0].parse::<i128>().map_err(|e| e.to_string())?;
            let frac_s = format!("{:0<3}", parts[1]);
            let d2 = frac_s[0..2].parse::<i128>().map_err(|e| e.to_string())?;
            let d3 = frac_s[2..3].chars().next().unwrap_or('0').to_digit(10).unwrap_or(0) as i128;
            let rounded = if d3 >= 5 { d2 + 1 } else { d2 };
            Ok(whole * 100 + rounded)
        }
        _ => Err(format!("Invalid decimal amount: {}", input)),
    }
}

pub fn is_valid_saudi_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.len() != 10 || (bytes[0] != b'1' && bytes[0] != b'2') {
        return false;
    }
    let mut sum: u32 = 0;
    for (idx, &b) in bytes.iter().enumerate() {
        if !b.is_ascii_digit() {
            return false;
        }
        let d = (b - b'0') as u32;
        if idx % 2 == 0 {
            let dbl = d * 2;
            sum += (dbl / 10) + (dbl % 10);
        } else {
            sum += d;
        }
    }
    sum % 10 == 0
}

pub fn check_elf64_16kb(data: &[u8]) -> Result<(usize, bool), String> {
    if data.len() < 64 || &data[0..4] != b"\x7fELF" {
        return Err("Not a valid ELF binary".to_string());
    }
    if data[4] != 2 {
        return Err("Not a 64-bit ELF binary (EI_CLASS != 2)".to_string());
    }
    let e_phoff = u64::from_le_bytes(data[32..40].try_into().unwrap()) as usize;
    let e_phentsize = u16::from_le_bytes(data[54..56].try_into().unwrap()) as usize;
    let e_phnum = u16::from_le_bytes(data[56..58].try_into().unwrap()) as usize;

    let mut load_count = 0usize;
    let mut all_ok = true;
    for i in 0..e_phnum {
        let off = e_phoff + i * e_phentsize;
        if off + 56 > data.len() {
            break;
        }
        let p_type = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
        if p_type == 1 {
            load_count += 1;
            let p_align = u64::from_le_bytes(data[off + 48..off + 56].try_into().unwrap());
            if p_align < 16384 || (p_align % 16384 != 0) {
                all_ok = false;
            }
        }
    }
    Ok((load_count, load_count > 0 && all_ok))
}

pub fn contains_trojan_bidi(text: &str) -> Vec<(usize, u32)> {
    let mut hits = Vec::new();
    for (idx, ch) in text.char_indices() {
        let cp = ch as u32;
        if (0x202A..=0x202E).contains(&cp) || (0x2066..=0x2069).contains(&cp) {
            hits.push((idx, cp));
        }
    }
    hits
}

fn print_help() {
    println!("gh-nbrain v1.0.0 — NBrain MENA Sovereign & DevSecOps GitHub CLI Extension");
    println!("Engineered by Eng. Nadeem Mohamed Badr El-Din (https://nadeembadr.com/about/) — NBrain (https://nbra.in)");
    println!();
    println!("Usage:");
    println!("  gh nbrain vat <subtotal> <SA|AE|EG|BH|OM|JO>");
    println!("  gh nbrain saudi-id <10-digit-id>");
    println!("  gh nbrain elf16kb <path-to-lib.so>");
    println!("  gh nbrain bidi-check <path-to-file>");
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        print_help();
        return;
    }
    match args[1].as_str() {
        "vat" if args.len() >= 4 => {
            let cents = parse_cents(&args[2]).unwrap_or_else(|e| {
                eprintln!("Error: {}", e);
                process::exit(1);
            });
            let (vat, tot, curr, rate) = calculate_vat_cents(cents, &args[3]).unwrap_or_else(|e| {
                eprintln!("Error: {}", e);
                process::exit(1);
            });
            println!(
                "{{\"country\":\"{}\",\"rate_pct\":{},\"currency\":\"{}\",\"subtotal\":\"{}.{:#02}\",\"vat\":\"{}.{:#02}\",\"total\":\"{}.{:#02}\"}}",
                args[3].to_uppercase(),
                rate,
                curr,
                cents / 100,
                (cents % 100).abs(),
                vat / 100,
                (vat % 100).abs(),
                tot / 100,
                (tot % 100).abs()
            );
        }
        "saudi-id" if args.len() >= 3 => {
            let valid = is_valid_saudi_id(&args[2]);
            println!("{{\"id\":\"{}\",\"valid\":{}}}", args[2], valid);
            if !valid {
                process::exit(2);
            }
        }
        "elf16kb" if args.len() >= 3 => {
            let bytes = fs::read(Path::new(&args[2])).unwrap_or_else(|e| {
                eprintln!("Read error: {}", e);
                process::exit(1);
            });
            match check_elf64_16kb(&bytes) {
                Ok((cnt, ok)) => {
                    println!("{{\"pt_load_segments\":{},\"android_16kb_compliant\":{}}}", cnt, ok);
                    if !ok {
                        process::exit(2);
                    }
                }
                Err(e) => {
                    eprintln!("ELF error: {}", e);
                    process::exit(1);
                }
            }
        }
        "bidi-check" if args.len() >= 3 => {
            let txt = fs::read_to_string(Path::new(&args[2])).unwrap_or_else(|e| {
                eprintln!("Read error: {}", e);
                process::exit(1);
            });
            let hits = contains_trojan_bidi(&txt);
            println!("{{\"trojan_bidi_count\":{},\"clean\":{}}}", hits.len(), hits.is_empty());
            if !hits.is_empty() {
                process::exit(2);
            }
        }
        _ => print_help(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vat_bahrain_10_and_saudi_15() {
        let sub = parse_cents("250.00").unwrap();
        let (vat_bh, tot_bh, curr_bh, _) = calculate_vat_cents(sub, "BH").unwrap();
        assert_eq!(vat_bh, 2500);
        assert_eq!(tot_bh, 27500);
        assert_eq!(curr_bh, "BHD");

        let sub_edge = parse_cents("1000.005").unwrap();
        assert_eq!(sub_edge, 100001);
        let (vat_sa, _, _, _) = calculate_vat_cents(sub_edge, "SA").unwrap();
        assert_eq!(vat_sa, 15000);
    }

    #[test]
    fn test_saudi_id_and_trojan_bidi() {
        assert!(is_valid_saudi_id("1000000008"));
        assert!(!is_valid_saudi_id("1000000009"));
        let poisoned = "if is_admin { \u{202E} }";
        assert_eq!(contains_trojan_bidi(poisoned).len(), 1);
        assert!(contains_trojan_bidi("منظومة إن برين").is_empty());
    }
}
