use std::path::PathBuf;

use antidetect_core::cohort::load_cohort_definition;
use fingerprint::generate::generate_fingerprint;
use fingerprint::{measure_dissimilarity, L_INTER_THRESHOLD, L_INTRA_THRESHOLD};
use vault::SecretSeed;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

#[test]
fn test_sp06_l_inter_and_l_intra_dissimilarity_thresholds_and_epistemic_annex() {
    const {
        assert!(
            L_INTER_THRESHOLD > L_INTRA_THRESHOLD,
            "I3 exige L_inter > L_intra por construção"
        );
    }

    let cohorts_dir = repo_root().join("cohorts");
    let cohort_br =
        load_cohort_definition(&cohorts_dir, "win11-rtx3060-br").expect("cohort BR carregado");
    let cohort_us =
        load_cohort_definition(&cohorts_dir, "win11-rtx4070-us").expect("cohort US carregado");

    let seed_a = SecretSeed::from_bytes([0x01u8; 32]);
    let seed_b = SecretSeed::from_bytes([0x07u8; 32]);

    let fp_br_a = generate_fingerprint(&seed_a, &cohort_br, 1);
    let fp_br_b = generate_fingerprint(&seed_b, &cohort_br, 1);
    let fp_us_b = generate_fingerprint(&seed_b, &cohort_us, 1);

    // 1. Dentro do mesmo cohort: distância entre perfis com sinais variáveis distintos >= L_intra
    let intra = measure_dissimilarity(&fp_br_a, &fp_br_b);
    assert!(intra.same_cohort);
    assert!(intra.is_proxy_metric_only);
    assert_eq!(intra.threshold_applied, L_INTRA_THRESHOLD);
    assert!(
        intra.passes_threshold,
        "distância intra-cohort ({}) deve ser >= L_intra ({})",
        intra.distance, L_INTRA_THRESHOLD
    );
    assert!(
        intra.uncontrolled_signals_annex.len() >= 6,
        "R-EPI-04 exige anexo obrigatório com sinais fora de controle"
    );

    // 2. Entre cohorts distintos: distância >= L_inter (e L_inter > L_intra)
    let inter = measure_dissimilarity(&fp_br_a, &fp_us_b);
    assert!(!inter.same_cohort);
    assert_eq!(inter.threshold_applied, L_INTER_THRESHOLD);
    assert!(
        inter.passes_threshold,
        "distância inter-cohort ({}) deve ser >= L_inter ({})",
        inter.distance, L_INTER_THRESHOLD
    );
    assert!(inter.distance > intra.distance);
}
