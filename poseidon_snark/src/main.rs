use ark_crypto_primitives::crh::poseidon::constraints::{CRHGadget, CRHParametersVar};
use ark_crypto_primitives::crh::poseidon::{CRH};
use ark_crypto_primitives::crh::{CRHScheme, CRHSchemeGadget};
use ark_crypto_primitives::sponge::poseidon::PoseidonConfig;

use ark_bls12_377::{Bls12_377, Fr};
use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::{fields::fp::{AllocatedFp, FpVar}};
use ark_groth16::{Groth16, ProvingKey, VerifyingKey, Proof};
use ark_relations::r1cs::ConstraintSystemRef;
use ark_relations::r1cs::ConstraintSynthesizer;
use ark_snark::{CircuitSpecificSetupSNARK, SNARK};
use ark_std::UniformRand;
use ark_std::rand::{Rng, SeedableRng, rngs::StdRng, CryptoRng};

use std::time::{Instant};

struct PoseidonCircuit {
    xs: Option<Vec<Fr>>,  // private input x_1, x_2, ..., x_l
    params: Option<PoseidonConfig::<Fr>>, // private hash parameters

    hash: Fr, //public hash
}

impl ConstraintSynthesizer<Fr> for PoseidonCircuit {
    fn generate_constraints(
        self,
        cs: ConstraintSystemRef<Fr>,
    ) -> Result<(), ark_relations::r1cs::SynthesisError> {
        let xs = self.xs.unwrap();
        let params = self.params.unwrap();
        let hash = self.hash;

        // Now genearating constraints for h = poseidon(x)
        let params_poseidon = CRHParametersVar::<Fr>::new_witness(cs.clone(), || Ok(params)).unwrap();
        let _hash_var = cs.new_input_variable(|| Ok(hash))?;

        let mut x_vars = Vec::new();

        for x_val in xs.iter() {
            x_vars.push(FpVar::Var(
                AllocatedFp::<Fr>::new_witness(cs.clone(), || Ok(x_val)).unwrap(),
            ));
        }

        let _crh_var = CRHGadget::<Fr>::evaluate(&params_poseidon, &x_vars).unwrap();
  
        println!("Number of constraints: {}", cs.num_constraints());
        Ok(())
    }
}

fn generate_parameters_hash<R: Rng + CryptoRng>(rng: &mut R, circuit: PoseidonCircuit) -> (ProvingKey<Bls12_377>, VerifyingKey<Bls12_377>) {

    // Generate proving and verification keys
    let (pk, vk) = Groth16::<Bls12_377>::setup(circuit, rng).expect("Parameter generation failed");

    (pk, vk)
}

// Generate the proof
fn generate_proof_hash(
    pk: &ProvingKey<Bls12_377>,
    circuit: PoseidonCircuit,
    rng: &mut StdRng,
) -> Proof<Bls12_377> {

    // Generate the proof using the proving key
    Groth16::<Bls12_377>::prove(pk, circuit, rng).expect("Proof generation failed")
}

// Verify the proof
fn verify_proof_hash(vk: &VerifyingKey<Bls12_377>, proof: &Proof<Bls12_377>, hash: Fr) -> bool {
    // Verify the proof with the verification key and the public input y
    let mut public_inputs = Vec::<Fr>::new();
    public_inputs.push(hash);

    Groth16::<Bls12_377>::verify(vk, &public_inputs, proof).expect("Verification failed")
}


fn run_poseidon(length: i32){
    // let mut rng = ark_std::test_rng();
    let rng = &mut StdRng::from_seed([50; 32]); // Random number generator with a fixed seed

    let mut mds = vec![vec![]; 3];
    for i in 0..3 {
        for _ in 0..3 {
            mds[i].push(Fr::rand(rng));
        }
    }

    let mut ark = vec![vec![]; 8 + 24];
    for i in 0..8 + 24 {
        for _ in 0..3 {
            ark[i].push(Fr::rand(rng));
        }
    }

    let mut xs = Vec::new();
    for _ in 0..length {
        let xval = rng.gen_range(0..1000);
        xs.push(Fr::from(xval));
    }

    let params = PoseidonConfig::<Fr>::new(8, 24, 31, mds, ark, 2, 1);
    let crh = CRH::<Fr>::evaluate(&params, xs.clone()).unwrap();

    let circuit = PoseidonCircuit {
        xs: Some(xs.clone()),
        params: Some(params.clone()),
        hash: crh.clone(),
    };

    let s1 = Instant::now();
    // Step 1: Generate parameters
    let (pk, vk) = generate_parameters_hash(rng, circuit);

    // Step 2: Generate the proof
    let circuit = PoseidonCircuit {
        xs: Some(xs.clone()),
        params: Some(params.clone()),
        hash: crh.clone(),
    };

    println!("Generating proof...");

    let proof = generate_proof_hash(&pk, circuit, rng);

    println!("Proof generated.");

    let e1 = s1.elapsed();

    println!("Verifying proof...");
    // Step 3: Verify the proof
    let s2 = Instant::now();
    let is_valid = verify_proof_hash(&vk, &proof, crh.clone());
    let e2 = s2.elapsed();

    if is_valid {
        println!("Proof is valid! h = poseidon(x) holds!\n");
    } else {
        println!("Proof is invalid.\n");
    }

    println!("---Poseidon for {:?}---", length);
    println!("Total time: \tProof Gen: \tProof Verification:");
    println!("{:?}\t{:?}\t{:?}\n\n", e1+e2, e1, e2);
}

fn main() {
    let lengths = vec![1, 10, 100, 1000, 10000, 100000, 1000000, 10000000];
    for l in lengths {
        run_poseidon(l);
    }
}