    // CEC isolated test harness. This code is inserted into upstream's cfg(test)
    // module only; it is never compiled into a CEC node or the runtime dependency.
    use super::ProvingKey;
    #[test]
    fn cec_malicious_private_witnesses() {
        let circuit_version=crate::bundle::BundleVersion::ironwood_v3().circuit_version();
        let pk=ProvingKey::build(circuit_version);
        let vk=VerifyingKey::build(circuit_version);
        let (valid, instance, _) = cec_nonzero_fixture(UnwrapErr(SysRng), circuit_version, false);
        let raw=instance.to_halo2_instance().iter().map(|p|p.to_vec()).collect();
        assert_eq!(MockProver::run(K,&valid,raw).unwrap().verify(),Ok(()));
        let proof=Proof::create(&pk,&[valid],core::slice::from_ref(&instance),UnwrapErr(SysRng)).unwrap();
        proof.verify(&vk,core::slice::from_ref(&instance)).unwrap();
        for case in ["value_creation", "wrong_ownership", "wrong_nullifier_key", "wrong_membership_path"] {
            let (mut circuit,mut public,note)=cec_nonzero_fixture(UnwrapErr(SysRng),circuit_version,false);
            match case {
                // A hidden output value different from the constrained output commitment.
                "value_creation"=>circuit.v_new=Value::known(crate::value::NoteValue::from_raw(1)),
                "wrong_ownership"=>{
                    let (_, wrong_fvk, _) = Note::dummy(&mut UnwrapErr(SysRng),None,NoteVersion::V3);
                    let alpha=pallas::Scalar::random(&mut UnwrapErr(SysRng));
                    let wrong_ak:crate::keys::SpendValidatingKey=wrong_fvk.clone().into();
                    public.rk=wrong_ak.randomize(&alpha);
                    public.nf_old=note.nullifier(&wrong_fvk);
                    circuit.alpha=Value::known(alpha);circuit.ak=Value::known(wrong_ak);
                    circuit.nk=Value::known(*wrong_fvk.nk());
                    circuit.rivk=Value::known(wrong_fvk.rivk(crate::keys::Scope::External));
                },
                "wrong_nullifier_key"=>{
                    let (_,wrong_fvk,_)=Note::dummy(&mut UnwrapErr(SysRng),None,NoteVersion::V3);
                    circuit.nk=Value::known(*wrong_fvk.nk());
                    public.nf_old=note.nullifier(&wrong_fvk);
                },
                "wrong_membership_path"=>circuit.path=Value::known(MerklePath::dummy(&mut UnwrapErr(SysRng)).auth_path()),
                _=>unreachable!(),
            }
            let raw=public.to_halo2_instance().iter().map(|p|p.to_vec()).collect();
            assert!(MockProver::run(K,&circuit,raw).unwrap().verify().is_err(),"constraint system accepted {case}");
            // This is a real invalid witness fed directly into the native IPA prover,
            // bypassing the honest Builder's ownership/balance/witness prechecks.
            match Proof::create(&pk,&[circuit],core::slice::from_ref(&public),UnwrapErr(SysRng)) {
                Ok(proof)=>{assert!(proof.verify(&vk,core::slice::from_ref(&public)).is_err(),"native verifier accepted {case}");std::eprintln!("CEC case {case}: native IPA proof produced; fixed verifier rejected");},
                Err(_)=>{std::eprintln!("CEC case {case}: native prover rejected before a proof was produced");},
            }
            std::eprintln!("CEC malicious native witness rejected: {case}");
        }
    }
