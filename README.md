# `gh-nbrain` — Official GitHub CLI Extension for MENA FinTech, Android 16KB & RTL Security

Zero-dependency **Rust** extension for the official GitHub CLI (`gh`), automatically discoverable via `gh extension search nbrain` (`gh-extension` topic).

Engineered by **Eng. Nadeem Mohamed Badr El-Din** ([nadeembadr.com](https://nadeembadr.com/about/) · ORCID [`0009-0005-5836-2631`](https://orcid.org/0009-0005-5836-2631)) at **NBrain** ([nbra.in](https://nbra.in/)).

## Install in 1 Command
```bash
gh extension install NBrain-Studio/gh-nbrain
```

## Usage
```bash
gh nbrain vat 1000.00 SA          # Exact integer-scaled ROUND_HALF_UP (SA 15%, BH 10%, AE 5%, EG 14%)
gh nbrain saudi-id 1000000008     # Saudi National ID / Iqama Luhn Mod-10 verification
gh nbrain elf16kb libapp.so       # Google Play Android 16KB (0x4000) PT_LOAD ELF64 check
gh nbrain bidi-check src/main.rs  # CVE-2021-42574 Trojan Source Unicode Bidi detector
```
