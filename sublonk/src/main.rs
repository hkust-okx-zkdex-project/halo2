mod bench_config;
mod bn254_convert;
mod input;
mod keygen;
mod kzg_params;
mod lookup;
mod multi_row_circuit;
mod permutation;
mod plonk_circuit;
mod preprocess;
mod prover;
mod verifier;

use crate::bench_config::{
    Config, DEFAULT_NUM_DIFFERENT_SEGMENTS, DEFAULT_POW_NUM_TABLE_CIRCUIT,
    DEFAULT_POW_NUM_WITNESS_CIRCUIT, DEFAULT_POW_SEGMENT_SIZE,
};
use crate::input::{generate_queried_circuit_indices, generate_sub_circuit_list};
use crate::multi_row_circuit::WitnessCircuit64;
use crate::preprocess::preprocess;
use crate::prover::{sublonk_prove, SublonkProof};
use crate::verifier::sublonk_verify;
use halo2_middleware::halo2curves::bn256::Fr;

fn run_benchmark(config: Config) {
    config.print_benchmark_info();

    let circuits = generate_sub_circuit_list(&config);

    let witness_circuit = WitnessCircuit64::new_empty(None, &config);
    let (
        halo2_params,
        lookup_params,
        fixed_tables,
        permutation_tables,
        fixed_tpp_list,
        permutation_tpp_list,
        witness_cs,
        permutation_witness_value_paddings,
        poly_u,
        poly_permutation_padding_list,
        g2_u,
        g1_affine_list_permutation_padding,
    ) = preprocess(&config, &circuits, &witness_circuit);

    let queried_circuit_indices = generate_queried_circuit_indices(&config);

    let left_values = vec![Fr::from(2); config.valid_num_witness_circuits];
    let right_values = vec![Fr::from(3); config.valid_num_witness_circuits];
    let public_inputs = (0..config.valid_num_witness_circuits)
        .flat_map(|i| match queried_circuit_indices[i] % 2 {
            0 => vec![left_values[i] + right_values[i]; config.segment_size],
            1 => vec![left_values[i] * right_values[i]; config.segment_size],
            _ => panic!("Invalid circuit index"),
        })
        .collect::<Vec<_>>();

    let SublonkProof {
        halo2_proof,
        fixed_lookup_proofs,
        permutation_lookup_proofs,
        fixed_statements,
        permutation_statements,
        padded_permutation_statements,
        permutation_proofs,
    } = sublonk_prove(
        &config,
        &halo2_params,
        &lookup_params,
        &left_values,
        &right_values,
        &public_inputs,
        &queried_circuit_indices,
        &fixed_tables,
        &permutation_tables,
        &fixed_tpp_list,
        &permutation_tpp_list,
        &permutation_witness_value_paddings,
        &poly_u,
        &poly_permutation_padding_list,
    );

    sublonk_verify(
        &halo2_params,
        &lookup_params,
        &halo2_proof,
        &public_inputs,
        &witness_cs,
        &fixed_tpp_list,
        &permutation_tpp_list,
        &fixed_lookup_proofs,
        &permutation_lookup_proofs,
        &fixed_statements,
        &permutation_statements,
        &padded_permutation_statements,
        &g1_affine_list_permutation_padding,
        g2_u,
        &permutation_proofs,
    );
}

// Benchmark 1: Varying lookup table size (2^2, ..., 2^15) with fixed 64 gates, 4 transaction types
// Covers Figure (a) and (c): showing matrix lookup overhead and scalability
fn benchmark_1_varying_table_size() {
    println!(
        "=== Benchmark 1: Varying Lookup Table Size (Fixed: 64 gates, 4 transaction types) ==="
    );
    let pow_segment_size = DEFAULT_POW_SEGMENT_SIZE;
    let num_different_segments = DEFAULT_NUM_DIFFERENT_SEGMENTS;

    // Generate powers of 2: 2^2, 2^3, ..., 2^15 (as shown in Figure a and c)
    for pow_num_table_circuit in 2..=15 {
        let config = Config::new(
            DEFAULT_POW_NUM_WITNESS_CIRCUIT,
            pow_segment_size,
            pow_num_table_circuit,
            num_different_segments,
        );
        run_benchmark(config);
    }
}

// Benchmark 2: Varying distinct transactions (2^1 to 2^10) with fixed 1024 table circuits, 64 gates
// Covers Figure (b): Impact of transaction type diversity on proving time
fn benchmark_2_varying_transactions() {
    println!(
        "=== Benchmark 2: Varying Distinct Transactions (Fixed: 1024 table circuits, 64 gates) ==="
    );
    let pow_num_table_circuit = DEFAULT_POW_NUM_TABLE_CIRCUIT;
    let pow_segment_size = DEFAULT_POW_SEGMENT_SIZE;

    // Generate powers of 2: 2^0, 2^1, 2^2, ..., 2^10 (1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024)
    for pow_num_segments in 0..=10 {
        let num_segments = 1 << pow_num_segments;
        let config = Config::new(
            DEFAULT_POW_NUM_WITNESS_CIRCUIT,
            pow_segment_size,
            pow_num_table_circuit,
            num_segments,
        );
        run_benchmark(config);
    }
}

// Benchmark 3: Monolithic PlonK (for comparison with Benchmark 1 in Figure d)
// Measures pure PlonK proving time - run cargo run --release --example universal-circuit
fn benchmark_3_comparison() {
    println!("=== Benchmark 3: Monolithic PlonK ===");
    println!("This benchmark measures pure PlonK without matrix lookup.");
    println!("For the full comparison shown in Figure (d), compare results with Benchmark 1.");
    println!("\nRun: cargo run --release --example universal-circuit");
    std::process::exit(0);
}

fn main() {
    println!("Rayon Threads: {}", rayon::current_num_threads());

    let benchmark_type = std::env::var("BENCHMARK_TYPE")
        .unwrap_or_else(|_| "1".to_string())
        .to_lowercase();

    match benchmark_type.as_str() {
        "1" => benchmark_1_varying_table_size(),
        "2" => benchmark_2_varying_transactions(),
        "3" => benchmark_3_comparison(),
        _ => {
            eprintln!(
                "Unknown BENCHMARK_TYPE: {}. Use '1', '2', or '3'",
                benchmark_type
            );
            eprintln!("  1: Varying lookup table size - Covers Figure (a) and (c)");
            eprintln!("  2: Varying distinct transactions - Covers Figure (b)");
            eprintln!("  3: Monolithic PlonK - Covers Figure (d) comparison baseline");
            std::process::exit(1);
        }
    }
}
