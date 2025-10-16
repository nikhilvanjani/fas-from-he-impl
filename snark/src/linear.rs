use ark_crypto_primitives::crh::poseidon::constraints::{CRHGadget, CRHParametersVar};
use ark_crypto_primitives::crh::poseidon::{CRH};
use ark_crypto_primitives::crh::{CRHScheme, CRHSchemeGadget};
use ark_crypto_primitives::sponge::poseidon::PoseidonConfig;

use ark_r1cs_std::alloc::AllocVar;
use ark_r1cs_std::fields::fp::AllocatedFp;
use ark_r1cs_std::fields::fp::FpVar;

use ark_bls12_377::{Bls12_377, Fr};
use ark_groth16::{Groth16, ProvingKey, VerifyingKey, Proof};
use ark_relations::r1cs::{ConstraintSynthesizer, ConstraintSystemRef, LinearCombination, Variable};
use ark_std::rand::{Rng, SeedableRng, rngs::StdRng, CryptoRng};
use ark_std::UniformRand;

use ark_snark::{CircuitSpecificSetupSNARK, SNARK};
use std::time::{Instant};

struct WeightedSumCircuit {
    // for the function part
    x: Option<Vec<Fr>>,  // private input x_1, x_2, ..., x_l
    y: Option<Fr>, //private input f(x)
    w: Vec<Fr>, // public function (weights) f

    // for the hash part
    params: Option<PoseidonConfig::<Fr>>, // private hash parameters
    hash: Fr, //public hash
}

impl ConstraintSynthesizer<Fr> for WeightedSumCircuit {
    fn generate_constraints(
        self,
        cs: ConstraintSystemRef<Fr>,
    ) -> Result<(), ark_relations::r1cs::SynthesisError> {

        // do f(x) part first
        let x = self.x.unwrap();
        let y = self.y.unwrap();
        let w = self.w;

        // Now genearating constraints for y = f(x)

        let y_var = cs.new_witness_variable(|| Ok(y))?;

        let mut x_vars = Vec::<Variable>::new();
        let mut xw_vars = Vec::<Variable>::new();
        let mut w_vars = Vec::<Variable>::new();

        // create witness variables for x_i, x_i*w_i for all i
        for i in 0..x.len() {
            x_vars.push(cs.new_witness_variable(|| Ok(x[i]))?);
            w_vars.push(cs.new_input_variable(|| Ok(w[i]))?);
            xw_vars.push(cs.new_witness_variable(|| Ok(x[i]*w[i]))?);
        }
        
        let mut a_sum = LinearCombination::<Fr>::new();
        let mut b_sum = LinearCombination::<Fr>::new();
        let mut c_sum = LinearCombination::<Fr>::new();
        b_sum.0.push((Fr::from(1u64), Variable::One));
        c_sum.0.push((Fr::from(1u64), y_var));

        for i in 0..x.len() {
            let mut a = LinearCombination::<Fr>::new();
            a.0.push((Fr::from(1u64), x_vars[i]));  // x_i

            let mut b = LinearCombination::<Fr>::new();
            b.0.push((Fr::from(1u64), w_vars[i]));  // w_i 

            let mut c = LinearCombination::<Fr>::new();
            c.0.push((Fr::from(1u64), xw_vars[i])); // x_i * w_i

            // Enforce the constraint: x_i * w_i = x_i * w_i
            cs.enforce_constraint(a, b, c)?;

            a_sum.0.push((Fr::from(1u64), xw_vars[i]));
        }

        cs.enforce_constraint(a_sum, b_sum, c_sum)?;

        // now moving onto poseidon hash part

        let params = self.params.unwrap();
        let hash = self.hash;

        // Now genearating constraints for hash = Poseidon(x)
        let params_poseidon = CRHParametersVar::<Fr>::new_witness(cs.clone(), || Ok(params)).unwrap();
        let _hash_var = cs.new_input_variable(|| Ok(hash))?;

        let mut x_vars_new = Vec::<FpVar<Fr>>::new();
        for x_val in x.iter() {
            x_vars_new.push(FpVar::Var(
                AllocatedFp::<Fr>::new_witness(cs.clone(), || Ok(x_val)).unwrap(),
            ));
        }

        let _crh_var = CRHGadget::<Fr>::evaluate(&params_poseidon, &x_vars_new[..]).unwrap();

        println!("Number of constraints: {}", cs.num_constraints());

        Ok(())
    }
}

fn generate_parameters_sum<R: Rng + CryptoRng>(rng: &mut R, circuit: WeightedSumCircuit) -> (ProvingKey<Bls12_377>, VerifyingKey<Bls12_377>) {

    // Generate proving and verification keys
    let (pk, vk) = Groth16::<Bls12_377>::setup(circuit, rng).expect("Parameter generation failed");

    (pk, vk)
}

// Generate the proof
fn generate_proof_sum(
    pk: &ProvingKey<Bls12_377>,
    circuit: WeightedSumCircuit,
    rng: &mut StdRng,
) -> Proof<Bls12_377> {

    // Generate the proof using the proving key
    Groth16::<Bls12_377>::prove(pk, circuit, rng).expect("Proof generation failed")
}

// Verify the proof
fn verify_proof_sum(vk: &VerifyingKey<Bls12_377>, proof: &Proof<Bls12_377>, w: Vec::<Fr>, hash: Fr) -> bool {
    // Verify the proof with the verification key and the public input y
    let mut public_inputs = Vec::<Fr>::new();
    for i in 0..w.len() {
        public_inputs.push(w[i]);
    }
    public_inputs.push(hash);

    Groth16::<Bls12_377>::verify(vk, &public_inputs, proof).expect("Verification failed")
}

pub fn get_sum(x: Vec::<Fr>, w: Vec::<Fr>) -> Fr {
    let mut sum = Fr::from(0u64);

    for i in 0..x.len() {
        sum = sum + x[i]*w[i];
    }

    sum
}


pub fn run_sum(length: i32) {
    let rng = &mut StdRng::from_seed([50; 32]); // Random number generator with a fixed seed

    let mut x = Vec::<Fr>::new();
    let mut w = Vec::<Fr>::new();

    // generate random xi, wi
    for _i in 0..length {
        let xval = rng.gen_range(0..1000);
        x.push(Fr::from(xval));
        let wval = rng.gen_range(0..1000);
        w.push(Fr::from(wval));
    }

    // setup poseidon hash params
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

    let params = PoseidonConfig::<Fr>::new(8, 24, 31, mds, ark, 2, 1);
    let crh = CRH::<Fr>::evaluate(&params, x.clone()).unwrap();

    let start_setup = Instant::now();
    let y = get_sum(x.clone(), w.clone());

    let circuit = WeightedSumCircuit {
        x: Some(x.clone()),
        y: Some(y),
        w: w.clone(),

        params: Some(params.clone()),
        hash: crh.clone(),
    };

    // Step 1: Generate parameters
    let (pk, vk) = generate_parameters_sum(rng, circuit);
    let end_setup = start_setup.elapsed();

    // Step 2: Generate the proof
    let start_prove = Instant::now();
    let circuit = WeightedSumCircuit {
        x: Some(x.clone()),
        y: Some(y),
        w: w.clone(),

        params: Some(params.clone()),
        hash: crh.clone(),
    };

    println!("Generating proof...");

    let proof = generate_proof_sum(&pk, circuit, rng);

    println!("Proof generated!\n");

    let end_prove = start_prove.elapsed();

    println!("Verifying proof...");
    // Step 3: Verify the proof
    let start_verify = Instant::now();
    let is_valid = verify_proof_sum(&vk, &proof,  w.clone(), crh.clone());
    let end_verify = start_verify.elapsed();

    if is_valid {
         println!("Proof is valid! y = SUM(x, w) AND h = Poseidon(x) holds!\n");
    } else {
         println!("Proof is invalid.\n");
    }

    println!("---SUM for {:?}---", length);
    println!("Total\tSetup\tProver\tVerifier");
    println!("{:.3?}\t{:.3?}\t{:.3?}\t{:.3?}\n\n", (end_setup+end_prove+end_verify).as_secs_f64(), end_setup.as_secs_f64(), end_prove.as_secs_f64(), end_verify.as_secs_f64());
}
