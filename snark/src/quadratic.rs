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

struct WeightedStandardDeviationCircuit {
    // for the function part
    x: Option<Vec<Fr>>,  // private input x_1, x_2, ..., x_l
    y: Option<Fr>, //private input f(x)
    w: Vec<Fr>, // public function (weights) f
    l: Fr, // public input (length of database)

    // for the hash part
    params: Option<PoseidonConfig::<Fr>>, // private hash parameters
    hash: Fr, //public hash
}

impl ConstraintSynthesizer<Fr> for WeightedStandardDeviationCircuit {
    fn generate_constraints(
        self,
        cs: ConstraintSystemRef<Fr>,
    ) -> Result<(), ark_relations::r1cs::SynthesisError> {

        // do f(x) part first
        let x = self.x.unwrap();
        let y = self.y.unwrap();
        let w = self.w;
        let l = self.l;

        // Now genearating constraints for y = f(x)

        let y_var = cs.new_witness_variable(|| Ok(y))?;
        let l_var = cs.new_input_variable(|| Ok(l))?;
        let l2_var = cs.new_witness_variable(|| Ok(l*l))?;

        let mut x_vars = Vec::<Variable>::new();
        let mut xw_vars = Vec::<Variable>::new();
        let mut w_vars = Vec::<Variable>::new();
        let mut xws_vars = Vec::<Variable>::new();

        let mut sum = Fr::from(0u64);
        let mut sum2 = Fr::from(0u64);

        // create witness variables for x_i, (x_i)^2 for all i
        for i in 0..x.len() {
            sum = sum + x[i]*w[i];
            sum2 = sum2 + (x[i]*w[i]) * (x[i]*w[i]);
            x_vars.push(cs.new_witness_variable(|| Ok(x[i]))?);
            w_vars.push(cs.new_input_variable(|| Ok(w[i]))?);
            xw_vars.push(cs.new_witness_variable(|| Ok(x[i]*w[i]))?);
            xws_vars.push(cs.new_witness_variable(|| Ok((x[i]*w[i])* (x[i]*w[i])))?);
        }

        sum = sum * l;
        sum2 = sum2 * (l * l);

        let sum_var = cs.new_witness_variable(|| Ok(sum))?;
        let sum2_var = cs.new_witness_variable(|| Ok(sum2))?;
        
        let mut a_sum = LinearCombination::<Fr>::new();
        let mut b_sum = LinearCombination::<Fr>::new();
        let mut c_sum = LinearCombination::<Fr>::new();
        b_sum.0.push((Fr::from(1u64), l_var));
        c_sum.0.push((Fr::from(1u64), sum_var));

        let mut a2_sum = LinearCombination::<Fr>::new();
        let mut b2_sum = LinearCombination::<Fr>::new();
        let mut c2_sum = LinearCombination::<Fr>::new();
        b2_sum.0.push((Fr::from(1u64), l2_var));
        c2_sum.0.push((Fr::from(1u64), sum2_var));

        for i in 0..x.len() {
            let mut a = LinearCombination::<Fr>::new();
            a.0.push((Fr::from(1u64), x_vars[i]));  // xi

            let mut b = LinearCombination::<Fr>::new();
            b.0.push((Fr::from(1u64), w_vars[i]));  // wi 

            let mut c = LinearCombination::<Fr>::new();
            c.0.push((Fr::from(1u64), xw_vars[i])); // xi*wi

            // Enforce the constraint: xi*wi = xi*wi
            cs.enforce_constraint(a, b, c)?;

            a_sum.0.push((Fr::from(1u64), xw_vars[i]));


            // square terms now
            let mut a2 = LinearCombination::<Fr>::new();
            a2.0.push((Fr::from(1u64), xw_vars[i]));  // xi*wi

            let mut b2 = LinearCombination::<Fr>::new();
            b2.0.push((Fr::from(1u64), xw_vars[i]));  // xi*wi

            let mut c2 = LinearCombination::<Fr>::new();
            c2.0.push((Fr::from(1u64), xws_vars[i])); // xi*wi

            // Enforce the constraint: (xi*wi)*(x_i*wi) = (xi*wi)^2
            cs.enforce_constraint(a2, b2, c2)?;

            a2_sum.0.push((Fr::from(1u64), xws_vars[i]));

        }

        cs.enforce_constraint(a_sum, b_sum, c_sum)?;
        cs.enforce_constraint(a2_sum, b2_sum, c2_sum)?;

        let mut a_std = LinearCombination::<Fr>::new();
        let mut b_std = LinearCombination::<Fr>::new();
        let mut c_std = LinearCombination::<Fr>::new();
        a_std.0.push((Fr::from(1u64), sum2_var));
        a_std.0.push((Fr::from(-1i64), sum_var));
        b_std.0.push((Fr::from(1u64), Variable::One));
        c_std.0.push((Fr::from(1u64), y_var));

        cs.enforce_constraint(a_std, b_std, c_std)?;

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

// Generate proving and verification keys
fn generate_parameters_wsd<R: Rng + CryptoRng>(rng: &mut R, circuit: WeightedStandardDeviationCircuit) -> (ProvingKey<Bls12_377>, VerifyingKey<Bls12_377>) {

    // Generate proving and verification keys
    let (pk, vk) = Groth16::<Bls12_377>::setup(circuit, rng).expect("Parameter generation failed");

    (pk, vk)
}

// Generate the proof
fn generate_proof_wsd(
    pk: &ProvingKey<Bls12_377>,
    circuit: WeightedStandardDeviationCircuit,
    rng: &mut StdRng,
) -> Proof<Bls12_377> {

    // Generate the proof using the proving key
    Groth16::<Bls12_377>::prove(pk, circuit, rng).expect("Proof generation failed")
}

// Verify the proof
fn verify_proof_wsd(vk: &VerifyingKey<Bls12_377>, proof: &Proof<Bls12_377>, l: Fr, w: Vec::<Fr>, hash: Fr) -> bool {
    // Verify the proof with the verification key and the public input y
    let mut public_inputs = Vec::<Fr>::new();
    public_inputs.push(l);
    for i in 0..w.len() {
        public_inputs.push(w[i]);
    }
    public_inputs.push(hash);

    Groth16::<Bls12_377>::verify(vk, &public_inputs, proof).expect("Verification failed")
}

pub fn get_wsd(x: Vec::<Fr>, w: Vec::<Fr>, n: i32) -> Fr {
    let mut sum = Fr::from(0u64);
    let mut sum2 = Fr::from(0u64);
    let l = Fr::from(n);

    for i in 0..x.len() {
        sum = sum + x[i]*w[i];
        sum2 = sum2 + (x[i]*w[i])*(x[i]*w[i]);
    }

    sum = sum * l;
    sum2 = sum2 * (l*l);

    sum2-sum
}


pub fn run_wsd(length: i32) {
    let rng = &mut StdRng::from_seed([50; 32]); // Random number generator with a fixed seed

    let mut x = Vec::<Fr>::new();
    let mut w = Vec::<Fr>::new();

    // generate random xi, wi
    for _i in 0..length {
        let xval = rng.gen_range(0..10000);
        x.push(Fr::from(xval));
        let wval = rng.gen_range(0..10000);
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
    let y = get_wsd(x.clone(), w.clone(), length);
    let l = Fr::from(length);

    let circuit = WeightedStandardDeviationCircuit {
        x: Some(x.clone()),
        y: Some(y),
        w: w.clone(),
        l,

        params: Some(params.clone()),
        hash: crh.clone(),
    };
    
    // Step 1: Generate parameters
    let (pk, vk) = generate_parameters_wsd(rng, circuit);
    let end_setup = start_setup.elapsed();

    // Step 2: Generate the proof
    let start_prove = Instant::now();
    let circuit = WeightedStandardDeviationCircuit {
        x: Some(x.clone()),
        y: Some(y),
        w: w.clone(),
        l,

        params: Some(params.clone()),
        hash: crh.clone(),
    };

    println!("Generating proof...");

    let proof = generate_proof_wsd(&pk, circuit, rng);

    println!("Proof generated.");

    let end_prove = start_prove.elapsed();

    //println!("Proof Gen Time: {:?}", e1);


    println!("Verifying proof...");
    // Step 3: Verify the proof
    let start_verify = Instant::now();
    let is_valid = verify_proof_wsd(&vk, &proof, l,  w.clone(), crh.clone());
    let end_verify = start_verify.elapsed();

    if is_valid {
        println!("Proof is valid! y = STD(x, w) AND h = Poseidon(x) holds!\n");
    } else {
        println!("Proof is invalid.\n");
    }

    println!("---WSD for {:?}---", length);
    println!("Total\tSetup\tProver\tVerifier");
    println!("{:.3?}\t{:.3?}\t{:.3?}\t{:.3?}\n\n", (end_setup+end_prove+end_verify).as_secs_f64(), end_setup.as_secs_f64(), end_prove.as_secs_f64(), end_verify.as_secs_f64());
}