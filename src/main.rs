/* SPDX-FileCopyrightText:  © 2025 Tobias Schmalz <github@choreutes.de>
 * SPDX-License-Identifier: MIT
 *
 * main.rs
 *
 * Defines the command-line interface and the overall process of the benchmark.
 */

mod benchmark_tools;
mod key_derivation;
mod pqmudh;
mod pqmudh_prep;
mod pqxdh;

pub use benchmark_tools::one_shot_benchmark;
pub use key_derivation::derive_keys;
pub use pqmudh::pqmudh_alice;
pub use pqmudh::pqmudh_bob;
pub use pqmudh_prep::pqmudh_alice_with_prep;
pub use pqxdh::pqxdh_alice_plain;
pub use pqxdh::pqxdh_bob_plain;

use benchmark_tools::{setup_parameters, vector_stats};

use clap::Parser;

use rand::SeedableRng;
use rand::rngs;

const GROUP_ORDER_BYTES: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
    0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10,
];

#[derive(Parser)]
struct Cli {
    /// The number of benchmarks to run and average
    #[arg(short, long, default_value = "1")]
    count: u32,
    /// Use Kyber1024 key encapsulation during key exchange
    #[arg(short, long, default_value = "false")]
    kyber: bool,
    /// Use one-time prekey for Bob during key exchange
    #[arg(short, long, default_value = "false")]
    opkb: bool,
    /// Output raw per-run measurements as CSV instead of averaged, human-readable text
    #[arg(short = 'r', long, default_value = "false")]
    raw_csv: bool,
}

fn main() {
    let args = Cli::parse();

    let mut rng = rngs::StdRng::from_os_rng();

    // This cannot fail if run on a CPU with at least 32 bits.
    let count: usize = args.count.try_into().expect("Number of runs should not be too large");

    let mut signal_pqxdh_results: Vec<f64> = Vec::with_capacity(count);
    let mut plain_pqxdh_results: Vec<f64> = Vec::with_capacity(count);
    let mut pqmudh_results: Vec<f64> = Vec::with_capacity(count);
    let mut pqmudh_prep_results: Vec<f64> = Vec::with_capacity(count);

    if args.raw_csv {
        println!("signal,plain,pqmudh,pqmudh_prep");
    }

    for _ in 0..args.count {
        let (parameters, bob_parameters) = setup_parameters(&mut rng, args.opkb, args.kyber);

        let (signal_pqxdh, plain_pqxdh, pqmudh, pqmudh_prep) = one_shot_benchmark(&parameters, &bob_parameters, &mut rng);

        if args.raw_csv {
            println!("{},{},{},{}", signal_pqxdh, plain_pqxdh, pqmudh, pqmudh_prep);
        } else {
            signal_pqxdh_results.push(signal_pqxdh.into());
            plain_pqxdh_results.push(plain_pqxdh.into());
            pqmudh_results.push(pqmudh.into());
            pqmudh_prep_results.push(pqmudh_prep.into());
        }
    }

    if !args.raw_csv {
        let count: f64 = args.count.into();

        let (signal_pqxdh_mean, signal_pqxdh_std_dev) = vector_stats(&signal_pqxdh_results, &count);
        let (plain_pqxdh_mean, plain_pqxdh_std_dev) = vector_stats(&plain_pqxdh_results, &count);
        let (pqmudh_mean, pqmudh_std_dev) = vector_stats(&pqmudh_results, &count);
        let (pqmudh_prep_mean, pqmudh_prep_std_dev) = vector_stats(&pqmudh_prep_results, &count);

        let rows = [
            ("PQXDH", plain_pqxdh_mean, plain_pqxdh_std_dev),
            ("pqMuDH", pqmudh_mean, pqmudh_std_dev),
            ("pqMuDH (w/ prep.)", pqmudh_prep_mean, pqmudh_prep_std_dev),
        ];

        println!("Benchmark parameters");
        println!("  count : {}", args.count);
        println!("  kyber : {}", if args.kyber { "yes" } else { "no" });
        println!("  opkb  : {}", if args.opkb { "yes" } else { "no" });
        println!();

        if args.count == 1 {
            println!("{:<20}{:>10}", "Protocol", "Mean (µs)");
            println!("{:-<30}", "");

            for (label, mean, _) in rows {
                println!("{:<20}{:>10.1}", label, mean);
            }

            println!();
            println!("Baseline: Full libsignal session setup took {:.1} µs", signal_pqxdh_mean);
        } else {
            println!("{:<20}{:>10}{:>14}", "Protocol", "Mean (µs)", "Std Dev (µs)");
            println!("{:-<44}", "");

            for (label, mean, std_dev) in rows {
                println!("{:<20}{:>10.1}{:>14.1}", label, mean, std_dev);
            }

            println!();
            println!("Baseline: Full libsignal session setup took {:.1}({:.1}) µs", signal_pqxdh_mean, signal_pqxdh_std_dev);
        }
    }
}
