use super::*;

#[test]
fn proof_builder_pool_boundary_routes_only_builder_and_restores_caller() {
    assert!(rayon::current_thread_index().is_none());
    let direct = run_proof_builder(None, || {
        assert!(rayon::current_thread_index().is_none());
        17
    });
    assert_eq!(direct, 17);
    for width in [1, 8, 10, 32] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(width)
            .build()
            .unwrap();
        let observed = run_proof_builder(Some(&pool), || {
            assert!(rayon::current_thread_index().is_some());
            rayon::current_num_threads()
        });
        assert_eq!(observed, width);
        assert!(rayon::current_thread_index().is_none());
    }
}
